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

//! Shared CLI runtime primitives:
//! - 16 MiB worker-thread stack dispatcher for Windows PQ/STARK/SLH-DSA-256s safety (`[S5-H5]`).
//! - Single-unlock cached [`CliWalletSession`] wrapping zeroizing seeds (`[S5-H5]`, `[S5-M5]`).
//! - Multi-peer RPC failover across `--nodes`, `PeerBook`, LAN discovery, and Mainline DHT
//!   bootstrap with implicit Mainnet peer discovery (`[S5-C7]`).
//! - Canonical network tag normalization (`"mainnet"`, `"testnet"`, `"devnet"`, accepting legacy
//!   `"practice"` as an alias for `"testnet"`, `[S5-M5]`).

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use xcr_cli::WalletFile;
use xcr_consensus::NetworkProfile;
use xcr_crypto::SignatureScheme;
use xcr_primitives::Address;
use xcr_sdk::{SlotRole, ZeroizingSeed};

use crate::passphrase_input::ZeroizingBytes;

/// Worker thread stack size (`16 MiB`) used by `xcr-cli` so STARK proving, `SLH-DSA-256s`, and
/// `ML-KEM-1024` never overflow Windows's `1 MiB` default main-thread stack (`[S5-H5]`).
pub(crate) const CLI_WORKER_STACK_BYTES: usize = 16 * 1024 * 1024;

/// Default local devnet node socket address.
pub(crate) const LOCAL_DEVNET_NODE_STR: &str = "127.0.0.1:9400";

/// Short LAN discovery probe duration for interactive CLI failover.
const CLI_LAN_DISCOVERY_WAIT: Duration = Duration::from_millis(250);

/// Runs `f` on a dedicated thread with a `16 MiB` stack (`[S5-H5]`), re-throwing panics cleanly
/// and returning `io::Error` if the OS refuses thread creation.
pub(crate) fn run_on_large_stack<T, F>(f: F) -> io::Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let handle = std::thread::Builder::new()
        .name("xcr-cli-main".to_owned())
        .stack_size(CLI_WORKER_STACK_BYTES)
        .spawn(f)?;
    match handle.join() {
        Ok(val) => Ok(val),
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

/// Returns the role-scoped `<wallet>.handlepins` anchor for read/query commands (`RB2-H5`,
/// `HI-30`, `LO-10`): fails closed to the isolated `temp_dir()` scratch anchor whenever `role`
/// is `None` or `Some(SlotRole::Decoy)`, so duress sessions NEVER read or mutate primary
/// `.handlepins`/`.aliases` and NEVER create `.decoy.*` files beside `wallet_path`.
pub(crate) fn scoped_handle_pins_anchor_for_role(
    wallet_path: &Path,
    role: Option<SlotRole>,
) -> std::path::PathBuf {
    xcr_cli::handle_pins_anchor_for_role(wallet_path, role.unwrap_or(SlotRole::Decoy))
}

/// Resolves an optional target account address (`address:…`, 64-hex, or `@handle.xcr`) for
/// read/query commands (`copilot-status`, `deposit-filter-show`, `legacy-sweep-pool`, `RB2-H5`,
/// `HI-30`), isolating Decoy sessions strictly into `temp_dir()` scratch storage, never touching
/// primary `.handlepins` or `.aliases`, and never prompting interactively for an encrypted
/// wallet's passphrase during a read-only query.
pub(crate) fn resolve_scoped_query_account_address(
    opts: &crate::CliOpts,
    spec: &str,
    peer: SocketAddr,
) -> io::Result<Address> {
    let trimmed = spec.trim();
    if let Some(addr) = xcr_crypto::parse_payable_address(trimmed) {
        return Ok(addr);
    }
    let unlocked = opts.wallet_session.try_unlock_without_prompt();
    let pin_anchor = scoped_handle_pins_anchor_for_role(
        opts.wallet_path.path(),
        unlocked.as_ref().map(UnlockedWalletHandle::role),
    );
    if let Some(ref u) = unlocked {
        xcr_cli::cli_resolve_account_address_for_seed(
            u.network_seed(),
            Some(pin_anchor.as_path()),
            trimmed,
            peer,
        )
    } else {
        xcr_cli::cli_resolve_account_address_for_wallet(Some(pin_anchor.as_path()), trimmed, peer)
    }
}

/// Canonical filesystem/sidecar network tag matching `xcr-wallet` (`[S5-M5]`):
/// `"mainnet"`, `"testnet"`, or `"devnet"` (never `"practice"`).
#[inline]
pub(crate) const fn canonical_network_tag(network: NetworkProfile) -> &'static str {
    match network {
        NetworkProfile::Mainnet => "mainnet",
        NetworkProfile::TestnetBeta => "testnet",
        NetworkProfile::LocalDevnet => "devnet",
    }
}

/// Parses a user-supplied network name into a canonical [`NetworkProfile`], cleanly accepting
/// legacy `"practice"` as an alias for `"testnet"` (`[S5-M5]`).
pub(crate) fn parse_network_name(raw: &str) -> Result<NetworkProfile, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Ok(NetworkProfile::Mainnet),
        "testnet" | "testnet-beta" | "practice" => Ok(NetworkProfile::TestnetBeta),
        "devnet" | "local" | "local-devnet" => Ok(NetworkProfile::LocalDevnet),
        other => Err(format!(
            "unknown network `{other}`; expected mainnet, testnet (or practice), or devnet"
        )),
    }
}

/// Normalizes a network tag string to its canonical form (`"practice"` -> `"testnet"`, `[S5-M5]`).
#[allow(dead_code)]
pub(crate) fn normalize_network_tag(raw: &str) -> Result<&'static str, String> {
    parse_network_name(raw).map(canonical_network_tag)
}

/// Returns `true` for public networks (`Mainnet` and `TestnetBeta`) that use `PeerBook` +
/// LAN/DHT discovery instead of loopback `127.0.0.1:9400` (`[S5-C7]`).
#[inline]
pub(crate) const fn is_public_network(network: NetworkProfile) -> bool {
    !matches!(network, NetworkProfile::LocalDevnet)
}

/// Parses a post-quantum signature scheme flag (`--scheme`).
pub(crate) fn parse_pq_scheme(raw: &str) -> Result<SignatureScheme, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "hybrid" | "hybrid65" | "ml-dsa-65" | "hybrid-ml-dsa-65" | "0x04" | "default" => {
            Ok(SignatureScheme::HybridSchnorr25519MlDsa65)
        }
        "hybrid87" | "ml-dsa-87" | "hybrid-ml-dsa-87" | "0x06" => {
            Ok(SignatureScheme::HybridMlDsa87)
        }
        "slh-dsa" | "slh-dsa-128s" | "0x03" => Ok(SignatureScheme::SlhDsa),
        "slh-dsa-256s" | "slh-dsa-shake-256s" | "post-lattice" | "0x07" => {
            Ok(SignatureScheme::SlhDsa256s)
        }
        other => Err(format!(
            "unknown signature scheme `{other}`; expected hybrid65, hybrid87, slh-dsa, or slh-dsa-256s"
        )),
    }
}

/// Human-readable display label for a [`SignatureScheme`].
pub(crate) const fn scheme_display_name(scheme: SignatureScheme) -> &'static str {
    match scheme {
        SignatureScheme::Ed25519 => "Ed25519 (0x00)",
        SignatureScheme::WotsPlusMerkle => "WOTS+ Merkle (0x01)",
        SignatureScheme::AccountSchnorr25519 => "AccountSchnorr25519 (0x02)",
        SignatureScheme::SlhDsa => "SLH-DSA-128s (0x03)",
        SignatureScheme::HybridSchnorr25519MlDsa65 => "HybridSchnorr25519MlDsa65 (0x04)",
        SignatureScheme::HybridMultisig => "HybridMultisig (0x05)",
        SignatureScheme::HybridMlDsa87 => "HybridMlDsa87 (0x06)",
        SignatureScheme::SlhDsa256s => "SLH-DSA-256s (0x07)",
    }
}

/// Returns `true` when an `io::Error` reflects a local validation/authentication/filesystem error
/// that MUST NOT trigger failover retries against other RPC peers.
fn is_non_retryable_local_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::InvalidInput
            | io::ErrorKind::PermissionDenied
            | io::ErrorKind::AlreadyExists
    )
}

/// Seeds `wallet_path`'s `PeerBook` with LAN-discovered nodes for `network` (strictly using
/// `network`'s canonical discovery ports so Mainnet and Testnet never cross-route) when the
/// saved book is empty.
fn seed_peer_book_with_nearby(network: NetworkProfile, wallet_path: &Path) -> Vec<SocketAddr> {
    if !is_public_network(network) {
        return Vec::new();
    }
    let nearby =
        xcr_p2p::wallet_peers::find_nearby_nodes_for_network(network, None, CLI_LAN_DISCOVERY_WAIT);
    if nearby.is_empty() {
        return nearby;
    }
    let file = xcr_cli::cli_wallet_peer_book_path(wallet_path);
    let mut book = xcr_p2p::PeerBook::open(Some(file), &[]);
    for &addr in &nearby {
        book.add_nearby(addr);
    }
    book.save();
    nearby
}

/// Resolves a single starting RPC node address for `network` when no explicit `--node` / `--nodes`
/// was given, fixing implicit Mainnet peer discovery (`[S5-C7]`).
///
/// Only call this when a command actually needs a network node (never for offline commands).
pub(crate) fn resolve_node_addr_for_network(
    network: NetworkProfile,
    wallet_path: &Path,
    explicit_node: Option<SocketAddr>,
    explicit_nodes: &[SocketAddr],
) -> SocketAddr {
    if let Some(addr) = explicit_node {
        return addr;
    }
    if let Some(&first) = explicit_nodes.first() {
        return first;
    }
    if !is_public_network(network) {
        return LOCAL_DEVNET_NODE_STR.parse().expect("valid loopback addr");
    }
    let file = xcr_cli::cli_wallet_peer_book_path(wallet_path);
    let book = xcr_p2p::PeerBook::open(Some(file), &[]);
    if book.known().is_empty() {
        let _ = seed_peer_book_with_nearby(network, wallet_path);
    }
    xcr_cli::cli_wallet_node(wallet_path)
}

/// Discovers candidate RPC peer addresses for multi-node commands (`bench`, `attack-audit`, etc.)
/// across `Mainnet` (both implicit and explicit), `TestnetBeta`, and `LocalDevnet` (`[S5-C7]`).
pub(crate) fn discover_network_peers(
    network: NetworkProfile,
    wallet_path: &Path,
    explicit_node: Option<SocketAddr>,
    explicit_nodes: &[SocketAddr],
) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if let Some(addr) = explicit_node {
        out.push(addr);
    }
    for &addr in explicit_nodes {
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    if !out.is_empty() {
        return out;
    }
    if !is_public_network(network) {
        out.push(LOCAL_DEVNET_NODE_STR.parse().expect("valid loopback addr"));
        return out;
    }
    for addr in seed_peer_book_with_nearby(network, wallet_path) {
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    for addr in xcr_cli::cli_wallet_candidate_nodes(wallet_path) {
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    if out.is_empty() {
        for addr in xcr_p2p::resolve_network_bootstrap_peers(network, Duration::from_millis(1_500))
        {
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    if out.is_empty() {
        out.push(LOCAL_DEVNET_NODE_STR.parse().expect("valid loopback addr"));
    }
    out
}

/// Executes an RPC operation with multi-peer failover (`[S5-C7]`):
/// - If `--nodes` is provided, rotates across `[explicit_node?, ..explicit_nodes]` in order.
/// - If only `--node` is provided, calls that exact pinned node.
/// - On `LocalDevnet` with no explicit node, calls `127.0.0.1:9400`.
/// - On `Mainnet` (implicit OR explicit `--mainnet`) and `TestnetBeta`, rotates across
///   `PeerBook` candidates via [`xcr_cli::cli_wallet_call_with_failover`] + LAN discovery via
///   [`xcr_p2p::wallet_peers::find_nearby_nodes_for_network`].
/// - Local validation/permission errors (`InvalidInput`, `PermissionDenied`, `AlreadyExists`)
///   abort immediately without hammering healthy peers.
pub(crate) fn call_with_peer_failover<T, F>(
    network: NetworkProfile,
    wallet_path: &Path,
    explicit_node: Option<SocketAddr>,
    explicit_nodes: &[SocketAddr],
    mut call: F,
) -> io::Result<(SocketAddr, T)>
where
    F: FnMut(SocketAddr) -> io::Result<T>,
{
    if !explicit_nodes.is_empty() {
        let mut candidates = Vec::with_capacity(explicit_nodes.len() + 1);
        if let Some(addr) = explicit_node {
            candidates.push(addr);
        }
        for &addr in explicit_nodes {
            if !candidates.contains(&addr) {
                candidates.push(addr);
            }
        }
        return run_failover_over_list(&candidates, call);
    }
    if let Some(addr) = explicit_node {
        return call(addr).map(|val| (addr, val));
    }
    if !is_public_network(network) {
        let addr: SocketAddr = LOCAL_DEVNET_NODE_STR.parse().expect("valid loopback addr");
        return call(addr).map(|val| (addr, val));
    }

    // Public network (Mainnet — implicit or explicit — or TestnetBeta): ensure LAN peers for
    // `network` are known when PeerBook starts empty, then rotate via `cli_wallet_call_with_failover`.
    let file = xcr_cli::cli_wallet_peer_book_path(wallet_path);
    let existing_empty = xcr_p2p::PeerBook::open(Some(file), &[]).known().is_empty();
    if existing_empty {
        let _ = seed_peer_book_with_nearby(network, wallet_path);
    }

    enum FailoverStep<T> {
        Done(T),
        LocalAbort(io::Error),
    }

    let mut tried_addrs: Vec<SocketAddr> = Vec::new();
    match xcr_cli::cli_wallet_call_with_failover(wallet_path, |addr| {
        tried_addrs.push(addr);
        match call(addr) {
            Ok(v) => Ok(FailoverStep::Done(v)),
            Err(e) if is_non_retryable_local_error(&e) => Ok(FailoverStep::LocalAbort(e)),
            Err(e) => Err(e),
        }
    }) {
        Ok((addr, FailoverStep::Done(v))) => Ok((addr, v)),
        Ok((_, FailoverStep::LocalAbort(e))) => Err(e),
        Err(book_err) => {
            // Final LAN discovery sweep on this network's canonical ports (never cross-network).
            let nearby = xcr_p2p::wallet_peers::find_nearby_nodes_for_network(
                network,
                None,
                CLI_LAN_DISCOVERY_WAIT,
            );
            let mut last_err = book_err;
            for addr in nearby {
                if tried_addrs.contains(&addr) {
                    continue;
                }
                match call(addr) {
                    Ok(val) => {
                        xcr_cli::record_wallet_peer_outcome(wallet_path, addr, true);
                        return Ok((addr, val));
                    }
                    Err(e) if is_non_retryable_local_error(&e) => return Err(e),
                    Err(e) => {
                        xcr_cli::record_wallet_peer_outcome(wallet_path, addr, false);
                        last_err = e;
                    }
                }
            }
            Err(last_err)
        }
    }
}

/// Tries `call` sequentially across `candidates`, stopping immediately on success or on a
/// non-retryable local error (`InvalidInput` / `PermissionDenied` / `AlreadyExists`).
pub(crate) fn run_failover_over_list<T, F>(
    candidates: &[SocketAddr],
    mut call: F,
) -> io::Result<(SocketAddr, T)>
where
    F: FnMut(SocketAddr) -> io::Result<T>,
{
    let mut last_err: Option<io::Error> = None;
    for &addr in candidates {
        match call(addr) {
            Ok(val) => return Ok((addr, val)),
            Err(e) if is_non_retryable_local_error(&e) => return Err(e),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotConnected,
            "no candidate RPC peers configured",
        )
    }))
}

/// Cached unlocked wallet state held in zeroizing memory for the lifetime of a CLI invocation
/// (`[S5-H5]`, `[S5-M5]`).
struct UnlockedWalletSlot {
    master_seed: ZeroizingSeed,
    network_seed: ZeroizingSeed,
    role: SlotRole,
    is_current_seed: bool,
    file_leaks_seed: bool,
}

/// Zero-copy handle to an unlocked wallet slot whose seeds are scrubbed on `Drop`.
#[derive(Clone)]
pub(crate) struct UnlockedWalletHandle(Arc<UnlockedWalletSlot>);

impl UnlockedWalletHandle {
    /// Network-scoped 32-byte signing seed (derived via `xcr_sdk::wallet_keys::network_seed_zeroizing`).
    #[inline]
    pub(crate) fn network_seed(&self) -> &[u8; 32] {
        self.0.network_seed.as_bytes()
    }

    /// Raw 32-byte master seed (for recovery words, century backups, and release keys only).
    #[inline]
    pub(crate) fn master_seed(&self) -> &[u8; 32] {
        self.0.master_seed.as_bytes()
    }

    /// Unlocked keystore slot role (`Alone`, `Guarded`, or `Decoy`).
    #[inline]
    pub(crate) fn role(&self) -> SlotRole {
        self.0.role
    }

    /// Whether the unlocked seed carries this release's CSPRNG mark.
    #[inline]
    pub(crate) fn is_current_seed(&self) -> bool {
        self.0.is_current_seed
    }

    /// Whether the keystore file leaks seed bytes in cleartext.
    #[inline]
    pub(crate) fn file_leaks_seed(&self) -> bool {
        self.0.file_leaks_seed
    }

    /// Account address for this wallet, honoring `<wallet>.accountbinding` after key rotation
    /// unless opened in a `SlotRole::Decoy` session (`[S5-E5]`).
    pub(crate) fn account_address(&self, wallet_path: &Path) -> Address {
        (!self.0.role.is_decoy())
            .then(|| xcr_cli::key_change::load_any_rotated_account_binding(wallet_path))
            .flatten()
            .map(|b| b.account_address)
            .unwrap_or_else(|| xcr_sdk::account_keypair(self.network_seed()).address())
    }

    /// Returns the [`xcr_cli::SeedCheck`] computed during the single unlock without running
    /// Argon2id a second time (`[S5-H5]`), honoring rotated `<wallet>.accountbinding` unless
    /// opened in a `SlotRole::Decoy` session.
    pub(crate) fn seed_check(&self, wallet_path: &Path) -> xcr_cli::SeedCheck {
        xcr_cli::SeedCheck {
            address: self.account_address(wallet_path),
            current: self.0.is_current_seed,
            file_leaks_seed: self.0.file_leaks_seed,
        }
    }
}

/// Single-unlock in-memory session cache for a [`WalletFile`] (`[S5-H5]`).
///
/// Cloning shares the same `Arc<Mutex<...>>` cache so multi-step CLI commands (Mainnet seed
/// verification + recipient-shield check + balance/pay/inheritance/etc.) run Argon2id strictly
/// ONCE per process invocation and wipe all seed material when dropped.
#[derive(Clone)]
pub(crate) struct CliWalletSession {
    wallet: WalletFile,
    cached: Arc<Mutex<Option<Arc<UnlockedWalletSlot>>>>,
    unlock_count: Arc<AtomicUsize>,
}

impl CliWalletSession {
    pub(crate) fn new(wallet: WalletFile) -> Self {
        Self {
            wallet,
            cached: Arc::new(Mutex::new(None)),
            unlock_count: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Underlying [`WalletFile`] for legacy wallet APIs that need path/passphrase access.
    #[allow(dead_code)]
    pub(crate) fn wallet_file(&self) -> &WalletFile {
        &self.wallet
    }

    /// Number of times this session actually unlocked the keystore from disk (1 after first
    /// `unlock()`, 0 if never unlocked).
    #[cfg(test)]
    pub(crate) fn unlock_count(&self) -> usize {
        self.unlock_count.load(Ordering::SeqCst)
    }

    /// Returns an unlocked handle without EVER prompting on an interactive terminal:
    /// - Returns the cached handle if already unlocked.
    /// - Unlocks if an explicit passphrase was attached (`--password-stdin` / `with_passphrase`)
    ///   or if the wallet file on disk is plaintext (`!is_encrypted_wallet_bytes`).
    /// - Returns `None` if the wallet file is missing or encrypted without a supplied passphrase,
    ///   so read-only queries never interrupt users with unexpected passphrase prompts.
    pub(crate) fn try_unlock_without_prompt(&self) -> Option<UnlockedWalletHandle> {
        {
            let guard = self.cached.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.as_ref() {
                return Some(UnlockedWalletHandle(Arc::clone(existing)));
            }
        }
        if !self.wallet.path().exists() {
            return None;
        }
        if self.wallet.new_file_passphrase().is_some() {
            return self.unlock().ok();
        }
        let raw = ZeroizingBytes::from_vec(
            xcr_cli::duress_pin::read_wallet_file(self.wallet.path()).ok()?,
        );
        if xcr_sdk::is_encrypted_wallet_bytes(raw.as_slice()) {
            return None;
        }
        drop(raw);
        self.unlock().ok()
    }

    /// Unlocks the wallet at most ONCE into zeroizing memory, registers role-strict
    /// recipient-shield, `.handlepins`, and silent-SOS hooks (matching
    /// `load_wallet_seed_with_role_zeroizing`), and returns a shared [`UnlockedWalletHandle`].
    pub(crate) fn unlock(&self) -> io::Result<UnlockedWalletHandle> {
        let mut guard = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.as_ref() {
            return Ok(UnlockedWalletHandle(Arc::clone(existing)));
        }

        let raw =
            ZeroizingBytes::from_vec(xcr_cli::duress_pin::read_wallet_file(self.wallet.path())?);
        let opened = xcr_cli::open_wallet_file(&self.wallet)?;
        let master_seed = opened.seed;
        let role = opened.role;
        let network = xcr_cli::cli_network();
        let network_seed =
            xcr_sdk::wallet_keys::network_seed_zeroizing(master_seed.as_bytes(), network);
        let is_current_seed = xcr_sdk::is_current_seed(master_seed.as_bytes());
        let file_leaks_seed = xcr_sdk::keystore_leaks_seed(raw.as_slice(), master_seed.as_bytes());
        drop(raw);

        // `DA-C4-03`, `DA-C4-04`, `DA-C4-05`, & `RC-CORE-3-01`: Register the active-account
        // wallet binding for primary sessions STRICTLY BEFORE `register_handle_pin_wallet` so
        // cross-wallet rotated primary accounts (`C != G`) index `SEED_HANDLE_PIN_WALLETS` under
        // their canonical rotated address `C` rather than Genesis `G`. Register role-strict
        // `.copilot` and `.handlepins` stores for BOTH primary and decoy sessions so decoy
        // unlocks NEVER read, trial-decrypt, or poison the real wallet's sidecars.
        if !role.is_decoy() {
            xcr_cli::key_change::register_active_account_wallet_for_network(
                network_seed.as_bytes(),
                self.wallet.path().to_path_buf(),
                network,
            );
        }
        xcr_cli::recipient_shield::register_shield_store(
            network_seed.as_bytes(),
            xcr_cli::recipient_shield::cli_co_pilot_path_for_role(
                self.wallet.path(),
                network_seed.as_bytes(),
                role,
            ),
        );
        xcr_cli::handles::register_handle_pin_wallet(
            network_seed.as_bytes(),
            xcr_cli::handles::handle_pins_anchor_for_role(self.wallet.path(), role),
        );
        xcr_cli::silent_sos::arm(
            &xcr_cli::silent_sos::sos_kit_path(self.wallet.path()),
            network_seed.as_bytes(),
        );

        self.unlock_count.fetch_add(1, Ordering::SeqCst);
        let slot = Arc::new(UnlockedWalletSlot {
            master_seed,
            network_seed,
            role,
            is_current_seed,
            file_leaks_seed,
        });
        *guard = Some(Arc::clone(&slot));
        Ok(UnlockedWalletHandle(slot))
    }

    /// Computes [`xcr_cli::SeedCheck`] using the cached single-unlock session (`[S5-H5]`).
    pub(crate) fn seed_check(&self) -> io::Result<xcr_cli::SeedCheck> {
        Ok(self.unlock()?.seed_check(self.wallet.path()))
    }
}

/// Refuses legacy clock-seeded or seed-leaking wallets on Mainnet (`17 H-04`), returning the
/// single-unlock [`UnlockedWalletHandle`] so callers never run Argon2id twice.
///
/// On non-Mainnet profiles (`TestnetBeta`, `LocalDevnet`), returns the unlocked handle without
/// refusing legacy seeds.
pub(crate) fn unlock_checked_wallet_for_network(
    network: NetworkProfile,
    wallet: &WalletFile,
) -> Result<UnlockedWalletHandle, String> {
    let session = CliWalletSession::new(wallet.clone());
    let handle = session
        .unlock()
        .map_err(|e| format!("couldn't open {}: {e}", wallet.display()))?;
    if network == NetworkProfile::Mainnet && (!handle.is_current_seed() || handle.file_leaks_seed())
    {
        return Err(format!(
            "{} was created by an earlier build whose seed or salt may be unsafe on Mainnet; migrate first with `xcr-cli move-wallet --wallet {} --new-wallet <NEW_PATH>`",
            wallet.display(),
            wallet.display()
        ));
    }
    Ok(handle)
}

/// Unlocks `wallet` via [`CliWalletSession`] (single Argon2id derivation, arming recipient-shield
/// and silent-SOS hooks) and refuses legacy/leaking seeds on the active network if it is Mainnet
/// (`17 H-04`).
pub(crate) fn unlock_checked_wallet(wallet: &WalletFile) -> Result<UnlockedWalletHandle, String> {
    unlock_checked_wallet_for_network(xcr_cli::cli_network(), wallet)
}

/// Enforces the Mainnet current-seed guard for early-dispatched commands whose downstream wallet
/// helpers accept `&WalletFile` (`swap-maker`, `export-watch-key`, `pool-pay-clean`, etc.,
/// `17 H-04`).
pub(crate) fn enforce_mainnet_seed_check_for_network(
    network: NetworkProfile,
    wallet: &WalletFile,
) -> Result<(), String> {
    if network != NetworkProfile::Mainnet || !wallet.path().exists() {
        return Ok(());
    }
    let _ = unlock_checked_wallet_for_network(network, wallet)?;
    Ok(())
}

/// Enforces the Mainnet current-seed guard for the active CLI network (`17 H-04`).
pub(crate) fn enforce_mainnet_current_seed(wallet: &WalletFile) -> Result<(), String> {
    enforce_mainnet_seed_check_for_network(xcr_cli::cli_network(), wallet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::AtomicUsize;
    use xcr_sdk::ZeroizingPassphrase;

    #[test]
    fn large_stack_dispatcher_runs_beyond_default_windows_1mib_stack() {
        // Allocate ~2.5 MiB on stack across nested frames — guaranteed to overflow a 1 MiB
        // Windows default thread stack, proving `run_on_large_stack` gives a real 16 MiB stack.
        #[inline(never)]
        fn touch_stack(depth: usize, seed: u8) -> u64 {
            let mut buf = [seed; 64 * 1024];
            buf[0] = buf[0].wrapping_add(depth as u8);
            buf[buf.len() - 1] = buf[buf.len() - 1].wrapping_add(1);
            let local = u64::from(buf[0]) + u64::from(buf[buf.len() - 1]);
            if depth == 0 {
                local
            } else {
                local + touch_stack(depth - 1, seed.wrapping_add(1))
            }
        }
        let sum = run_on_large_stack(|| touch_stack(40, 7)).unwrap();
        assert!(sum > 0);
    }

    #[test]
    fn network_tag_normalization_maps_practice_to_testnet_and_preserves_canonical_names() {
        assert_eq!(canonical_network_tag(NetworkProfile::Mainnet), "mainnet");
        assert_eq!(
            canonical_network_tag(NetworkProfile::TestnetBeta),
            "testnet"
        );
        assert_eq!(canonical_network_tag(NetworkProfile::LocalDevnet), "devnet");

        assert_eq!(
            parse_network_name("practice").unwrap(),
            NetworkProfile::TestnetBeta
        );
        assert_eq!(normalize_network_tag("practice").unwrap(), "testnet");
        assert_eq!(normalize_network_tag("PRACTICE").unwrap(), "testnet");
        assert_eq!(normalize_network_tag("testnet").unwrap(), "testnet");
        assert_eq!(normalize_network_tag("mainnet").unwrap(), "mainnet");
        assert_eq!(normalize_network_tag("devnet").unwrap(), "devnet");
        assert!(parse_network_name("bogus-net").is_err());
    }

    #[test]
    fn parse_pq_scheme_accepts_slh_dsa_256s_and_rejects_unknown() {
        assert_eq!(
            parse_pq_scheme("slh-dsa-256s").unwrap(),
            SignatureScheme::SlhDsa256s
        );
        assert_eq!(
            parse_pq_scheme("0x07").unwrap(),
            SignatureScheme::SlhDsa256s
        );
        assert_eq!(
            parse_pq_scheme("hybrid65").unwrap(),
            SignatureScheme::HybridSchnorr25519MlDsa65
        );
        assert_eq!(
            parse_pq_scheme("hybrid87").unwrap(),
            SignatureScheme::HybridMlDsa87
        );
        assert_eq!(parse_pq_scheme("slh-dsa").unwrap(), SignatureScheme::SlhDsa);
        assert!(parse_pq_scheme("rsa-1024").is_err());
    }

    #[test]
    fn multi_peer_failover_rotates_past_dead_peers_and_stops_on_local_errors() {
        let dead1: SocketAddr = "127.0.0.1:19401".parse().unwrap();
        let dead2: SocketAddr = "127.0.0.1:19402".parse().unwrap();
        let live: SocketAddr = "127.0.0.1:19403".parse().unwrap();
        let mut tried = Vec::new();
        let (picked, val) = run_failover_over_list(&[dead1, dead2, live], |addr| {
            tried.push(addr);
            if addr == live {
                Ok("ok-from-live")
            } else {
                Err(io::Error::new(io::ErrorKind::TimedOut, "peer unreachable"))
            }
        })
        .unwrap();
        assert_eq!(picked, live);
        assert_eq!(val, "ok-from-live");
        assert_eq!(tried, vec![dead1, dead2, live]);

        // Local InvalidInput aborts on first peer without hammering remaining peers.
        let mut tried_local = Vec::new();
        let err = run_failover_over_list::<(), _>(&[dead1, dead2, live], |addr| {
            tried_local.push(addr);
            Err(io::Error::new(io::ErrorKind::InvalidInput, "bad flag"))
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(tried_local, vec![dead1]);
    }

    #[test]
    fn single_unlock_session_runs_argon2id_once_across_cloned_handles_and_seed_check() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_single_unlock_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("enc.wallet");
        let seed = xcr_sdk::new_master_seed();
        let save_wf =
            WalletFile::with_passphrase(&wallet_path, ZeroizingPassphrase::from("vault-pass-42"));
        xcr_cli::save_wallet_seed(&save_wf, &seed).unwrap();

        let prompt_calls = Arc::new(AtomicUsize::new(0));
        let prompt_counter = Arc::clone(&prompt_calls);
        let asking_wf = WalletFile::asking(
            &wallet_path,
            Arc::new(move |_| {
                prompt_counter.fetch_add(1, Ordering::SeqCst);
                Ok(ZeroizingPassphrase::from("vault-pass-42"))
            }),
        );
        let session = CliWalletSession::new(asking_wf);
        let cloned = session.clone();

        // Step 1: Mainnet-style seed check unlocks ONCE.
        let chk = session.seed_check().unwrap();
        assert!(chk.current);
        assert!(!chk.file_leaks_seed);
        assert_eq!(session.unlock_count(), 1);
        assert_eq!(prompt_calls.load(Ordering::SeqCst), 1);

        // Step 2..5: Cloned session reuses cached zeroizing seeds with ZERO extra unlocks!
        for _ in 0..4 {
            let h = cloned.unlock().unwrap();
            assert_eq!(h.master_seed(), &seed);
            assert_eq!(h.role(), SlotRole::Alone);
        }
        assert_eq!(session.unlock_count(), 1);
        assert_eq!(prompt_calls.load(Ordering::SeqCst), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforce_mainnet_seed_check_rejects_legacy_weak_seed_and_allows_devnet() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_weak_seed_guard_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("legacy.wallet");
        // Write a raw unmarked 32-byte seed (`!is_current_seed`).
        let legacy_seed = [0x42u8; 32];
        assert!(!xcr_sdk::is_current_seed(&legacy_seed));
        let wf = WalletFile::new(&wallet_path);
        xcr_cli::save_wallet_seed(&wf, &legacy_seed).unwrap();

        let mainnet_err =
            enforce_mainnet_seed_check_for_network(NetworkProfile::Mainnet, &wf).unwrap_err();
        assert!(
            mainnet_err.contains("move-wallet"),
            "Mainnet must refuse legacy unmarked seed with move-wallet hint: {mainnet_err}"
        );
        enforce_mainnet_seed_check_for_network(NetworkProfile::LocalDevnet, &wf)
            .expect("LocalDevnet allows legacy seed for testing");

        // A current CSPRNG-marked seed passes on Mainnet.
        let good_path = dir.join("current.wallet");
        let good_wf =
            WalletFile::with_passphrase(&good_path, ZeroizingPassphrase::from("strong-pass-123"));
        let good_seed = xcr_sdk::new_master_seed();
        xcr_cli::save_wallet_seed(&good_wf, &good_seed).unwrap();
        enforce_mainnet_seed_check_for_network(NetworkProfile::Mainnet, &good_wf)
            .expect("Mainnet accepts current encrypted CSPRNG seed");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rb2_h5_scoped_query_handle_pins_isolate_decoy_and_leave_zero_decoy_files_in_wallet_dir() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_rb2_h5_decoy_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("credit.wallet");

        // Primary role resolves to wallet_path; Decoy AND None both fail closed into temp_dir().
        let primary = scoped_handle_pins_anchor_for_role(&wallet_path, Some(SlotRole::Guarded));
        let decoy = scoped_handle_pins_anchor_for_role(&wallet_path, Some(SlotRole::Decoy));
        let unknown = scoped_handle_pins_anchor_for_role(&wallet_path, None);
        assert_eq!(primary, wallet_path);
        assert_eq!(decoy, unknown);
        assert!(!decoy.starts_with(&dir));

        // Resolving `@alice.xcr` via `cli_resolve_account_address_for_wallet` with the decoy
        // anchor records the TOFU pin inside `temp_dir()` and MUST leave ZERO `.decoy.*` or
        // primary `.handlepins` files inside `wallet_dir`!
        let owner = Address::from_bytes([0x44; 32]);
        let uri = xcr_sdk::stealth_keypair(&[0x45; 32])
            .meta_address()
            .to_uri();
        let mut ep =
            xcr_p2p::DatagramEndpoint::bind_loopback(0xa511, Duration::from_millis(100)).unwrap();
        let peer = ep.local_addr();
        let uri_bg = uri.clone();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(xcr_p2p::NodeRpcRequest::ResolveHandle { .. }) =
                    xcr_p2p::NodeRpcRequest::decode(&pkt.frame.payload)
                else {
                    continue;
                };
                let resp = xcr_p2p::NodeRpcResponse::HandleResolution {
                    found: true,
                    normalized_name: "alice".to_owned(),
                    owner,
                    stealth_uri: uri_bg.clone(),
                    owner_since_epoch: 10,
                };
                let _ =
                    ep.send_1rtt_raw(src, xcr_p2p::ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });
        let resolved = xcr_cli::cli_resolve_account_address_for_wallet(
            Some(decoy.as_path()),
            "@alice.xcr",
            peer,
        )
        .unwrap();
        assert_eq!(resolved, owner);
        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        for entry in fs::read_dir(&dir).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(
                !name.contains(".decoy") && !name.contains("handlepins"),
                "RB2-H5: unexpected file `{name}` written into wallet_dir during Decoy handle pin"
            );
        }

        if let Some(p) = decoy.parent() {
            let _ = fs::remove_dir_all(p);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_seed_check_honors_rotated_binding_and_read_only_never_prompts() {
        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_session_polish_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("owner.wallet");

        // Build dual-slot wallet with primary passphrase + decoy PIN.
        let primary_seed = xcr_sdk::new_master_seed();
        let primary_wf = WalletFile::with_passphrase(
            &wallet_path,
            ZeroizingPassphrase::from("primary-pass-polish"),
        );
        xcr_cli::save_wallet_seed(&primary_wf, &primary_seed).unwrap();
        let decoy_master = xcr_cli::duress_pin::set_duress_pin(
            &wallet_path,
            "primary-pass-polish",
            "87654321",
            None,
        )
        .unwrap();

        // Write a rotated canonical account binding beside `owner.wallet`.
        let rotated_acct = Address::from_bytes([0x5A; 32]);
        let rec = xcr_crypto::custody_codecs::sidecars::AccountBindingRecord {
            account_address: rotated_acct,
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: 2,
        };
        let encoded = xcr_crypto::custody_codecs::sidecars::encode_account_binding(&rec).unwrap();
        let binding_path =
            xcr_cli::SidecarKind::AccountBinding.path_for(&wallet_path, xcr_cli::cli_network());
        xcr_secrets::write_owner_only_file(&binding_path, &encoded).unwrap();

        // 1. Primary `seed_check()` honors the rotated canonical account address.
        let primary_sess = CliWalletSession::new(primary_wf);
        let primary_chk = primary_sess.seed_check().unwrap();
        assert_eq!(primary_chk.address, rotated_acct);

        // 2. Decoy `seed_check()` stays strictly isolated to the unrotated decoy address and
        //    registers role-strict isolated `.copilot` path (never `<wallet>.copilot`).
        let decoy_wf =
            WalletFile::with_passphrase(&wallet_path, ZeroizingPassphrase::from("87654321"));
        let decoy_sess = CliWalletSession::new(decoy_wf);
        let decoy_handle = decoy_sess.unlock().unwrap();
        let decoy_net =
            xcr_sdk::wallet_keys::network_seed_zeroizing(&decoy_master, xcr_cli::cli_network());
        let expected_decoy_addr = xcr_sdk::account_keypair(decoy_net.as_bytes()).address();
        let decoy_chk = decoy_sess.seed_check().unwrap();
        assert_eq!(decoy_chk.address, expected_decoy_addr);
        assert_ne!(decoy_chk.address, rotated_acct);
        let registered_copilot =
            xcr_cli::recipient_shield::shield_store(decoy_handle.network_seed()).unwrap();
        assert!(
            !registered_copilot.starts_with(&dir),
            "DA-C4-03: decoy shield store must stay isolated outside wallet_dir, got {registered_copilot:?}"
        );

        // 3. `try_unlock_without_prompt()` on an interactive `WalletFile::asking` encrypted wallet
        //    returns `None` with ZERO terminal prompt invocations!
        let prompt_calls = Arc::new(AtomicUsize::new(0));
        let prompt_counter = Arc::clone(&prompt_calls);
        let asking_wf = WalletFile::asking(
            &wallet_path,
            Arc::new(move |_| {
                prompt_counter.fetch_add(1, Ordering::SeqCst);
                Ok(ZeroizingPassphrase::from("primary-pass-polish"))
            }),
        );
        let asking_sess = CliWalletSession::new(asking_wf);
        assert!(asking_sess.try_unlock_without_prompt().is_none());
        assert_eq!(
            prompt_calls.load(Ordering::SeqCst),
            0,
            "read-only query must NEVER prompt for passphrase on an un-unlocked encrypted wallet"
        );
        // Once explicitly unlocked, `try_unlock_without_prompt()` returns the cached handle with
        // zero extra prompts.
        assert!(asking_sess.unlock().is_ok());
        assert_eq!(prompt_calls.load(Ordering::SeqCst), 1);
        assert!(asking_sess.try_unlock_without_prompt().is_some());
        assert_eq!(prompt_calls.load(Ordering::SeqCst), 1);

        let decoy_pin_anchor = xcr_cli::handle_pins_anchor_for_role(&wallet_path, SlotRole::Decoy);
        if let Some(p) = decoy_pin_anchor.parent() {
            let _ = fs::remove_dir_all(p);
        }
        if let Some(p) = registered_copilot.parent() {
            let _ = fs::remove_dir_all(p);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rc_core_3_01_cli_session_unlock_registers_handle_pin_wallet_under_rotated_canonical_address()
    {
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = std::env::temp_dir().join(format!(
            "xcr_cli_rc3_01_rotated_pins_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        xcr_secrets::create_owner_only_dir(&dir).unwrap();
        let wallet_path = dir.join("rotated_new.wallet");

        // Fresh wallet whose network seed has Genesis address `G`, bound via `.accountbinding`
        // to a distinct canonical rotated account address `C != G` (cross-wallet key rotation).
        let new_master_seed = [0x6Eu8; 32];
        let wf = WalletFile::new(&wallet_path);
        xcr_cli::save_wallet_seed(&wf, &new_master_seed).unwrap();
        let net_seed =
            xcr_sdk::wallet_keys::network_seed_zeroizing(&new_master_seed, xcr_cli::cli_network());
        let genesis_g = xcr_sdk::account_keypair(net_seed.as_bytes()).address();
        let canonical_c = Address::from_bytes([0xC7; 32]);
        assert_ne!(canonical_c, genesis_g);

        let rec = xcr_crypto::custody_codecs::sidecars::AccountBindingRecord {
            account_address: canonical_c,
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: 2,
        };
        let encoded = xcr_crypto::custody_codecs::sidecars::encode_account_binding(&rec).unwrap();
        let binding_path =
            xcr_cli::SidecarKind::AccountBinding.path_for(&wallet_path, xcr_cli::cli_network());
        xcr_secrets::write_owner_only_file(&binding_path, &encoded).unwrap();

        // Unlock via `CliWalletSession::unlock` (which opens the wallet directly without
        // `load_master_seed_with_role_zeroizing`): `SEED_HANDLE_PIN_WALLETS` MUST be keyed by
        // canonical `C` (NOT `G`).
        let sess = CliWalletSession::new(wf);
        let unlocked = sess.unlock().unwrap();
        assert_eq!(
            xcr_cli::handles::registered_handle_pin_wallet_for_addr(&canonical_c),
            Some(wallet_path.clone()),
            "RC-CORE-3-01: CliWalletSession::unlock must register <new_wf> under canonical rotated C"
        );

        let real_carol = Address::from_bytes([0xCC; 32]);
        let spoof_carol = Address::from_bytes([0xEE; 32]);
        let carol_stealth = xcr_sdk::stealth_keypair(&[0xCC; 32])
            .meta_address()
            .to_uri();
        let serve_spoof = Arc::new(AtomicBool::new(false));
        let serve_spoof_bg = Arc::clone(&serve_spoof);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let mut ep =
            xcr_p2p::DatagramEndpoint::bind_loopback(0xc851, Duration::from_millis(50)).unwrap();
        let peer = ep.local_addr();
        let srv = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let Ok((src, pkt)) = ep.recv_packet() else {
                    continue;
                };
                let Some(xcr_p2p::NodeRpcRequest::ResolveHandle { name }) =
                    xcr_p2p::NodeRpcRequest::decode(&pkt.frame.payload)
                else {
                    continue;
                };
                let resp = xcr_p2p::NodeRpcResponse::HandleResolution {
                    found: true,
                    normalized_name: xcr_sdk::normalize_xcr_handle(&name).unwrap_or(name),
                    owner: if serve_spoof_bg.load(Ordering::SeqCst) {
                        spoof_carol
                    } else {
                        real_carol
                    },
                    stealth_uri: carol_stealth.clone(),
                    owner_since_epoch: 1,
                };
                let _ =
                    ep.send_1rtt_raw(src, xcr_p2p::ChannelTag::ClientRpcResponse, &resp.encode());
            }
        });

        let resolved = xcr_cli::cli_resolve_account_address_for_seed(
            unlocked.network_seed(),
            None,
            "@carol.xcr",
            peer,
        )
        .unwrap();
        assert_eq!(resolved, real_carol);
        let has_pins = fs::read_dir(&dir).unwrap().any(|e| {
            e.unwrap()
                .file_name()
                .to_string_lossy()
                .contains("handlepins")
        });
        assert!(
            has_pins,
            "RC-CORE-3-01: rotated primary wallet must persist TOFU pin to <new_wf>.handlepins"
        );
        serve_spoof.store(true, Ordering::SeqCst);
        assert!(
            xcr_cli::cli_resolve_account_address_for_seed(
                unlocked.network_seed(),
                None,
                "@carol.xcr",
                peer,
            )
            .is_err(),
            "RC-CORE-3-01: rotated primary wallet must enforce TOFU pin against key substitution"
        );

        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
