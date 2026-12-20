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

//! The wallet file on disk: creating, loading, encrypting and moving it, the passphrase and
//! the network whose keys are in use.

use std::net::SocketAddr;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use std::{fs, io};

use crate::node_rpc::rpc_call;
use xcr_consensus::NetworkProfile;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse};
use xcr_sdk::{
    ActivityEntry, EncryptedActivityLog, OpenedWallet, SlotRole, ZeroizingPassphrase,
    ZeroizingSeed, is_encrypted_wallet_bytes, is_paired_wallet_bytes, keystore_needs_upgrade,
    open_and_pair, open_any_wallet, reseal_slot, seal_paired_wallet,
};

use crate::duress_pin::{
    forget_migration_backups, keystore_io_err as keystore_err, migrate_wallet_file,
    read_wallet_file,
};
use xcr_primitives::{Address, Amount};

use crate::node_rpc::DEFAULT_RPC_TIMEOUT;
use crate::safe_send::{SafeSendError, cli_move_to_new_wallet_with_seeds};

/// Persisted 32-byte wallet master seed stored locally on disk (`XCRSEED1` + 32 bytes). The
/// magic is the plain format and its version ([`xcr_sdk::key_file::PLAIN_WALLET`]).
pub const WALLET_FILE_MAGIC: [u8; 8] = *b"XCRSEED1";

/// Asks for the passphrase of the wallet file at the path given, when it turns out to be
/// encrypted. `xcr-cli` passes a no-echo terminal prompt; an app passes nothing and gives the
/// passphrase up front ([`WalletFile::with_passphrase`]).
pub type PassphrasePrompt = Arc<dyn Fn(&Path) -> io::Result<ZeroizingPassphrase> + Send + Sync>;

#[derive(Clone)]
enum PassphraseSource {
    None,
    Given(ZeroizingPassphrase),
    Ask {
        prompt: PassphrasePrompt,
        answer: Arc<OnceLock<ZeroizingPassphrase>>,
        asking: Arc<Mutex<()>>,
    },
}

/// A wallet file and how to get the passphrase that opens it.
///
/// Every wallet function that opens the file takes one of these, so the passphrase travels with
/// the call that needs it: there is no process-wide password, no environment variable, and two
/// threads opening two wallets never see each other's passphrase. It dereferences to the file's
/// [`Path`], for the side files kept beside it.
#[derive(Clone)]
pub struct WalletFile {
    path: PathBuf,
    source: PassphraseSource,
}

impl std::fmt::Debug for WalletFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletFile")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl WalletFile {
    /// A wallet file opened without a passphrase: only a plain (`XCRSEED1`) file opens, and a
    /// new file is written unencrypted.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            source: PassphraseSource::None,
        }
    }

    /// A wallet file with its passphrase. A new file is sealed with it.
    pub fn with_passphrase(path: impl Into<PathBuf>, passphrase: ZeroizingPassphrase) -> Self {
        let source = if passphrase.is_empty() {
            PassphraseSource::None
        } else {
            PassphraseSource::Given(passphrase)
        };
        Self {
            path: path.into(),
            source,
        }
    }

    /// A wallet file whose passphrase is asked for with `prompt` the first time an encrypted file
    /// is opened, and then kept by this value (and its clones) only. A new file is written
    /// unencrypted: choosing a passphrase is always explicit.
    pub fn asking(path: impl Into<PathBuf>, prompt: PassphrasePrompt) -> Self {
        Self {
            path: path.into(),
            source: PassphraseSource::Ask {
                prompt,
                answer: Arc::new(OnceLock::new()),
                asking: Arc::new(Mutex::new(())),
            },
        }
    }

    /// The same way of getting a passphrase, for another file (a new wallet, a sponsor's wallet).
    pub fn at(&self, path: impl Into<PathBuf>) -> Self {
        let source = match &self.source {
            PassphraseSource::Ask { prompt, .. } => PassphraseSource::Ask {
                prompt: prompt.clone(),
                answer: Arc::new(OnceLock::new()),
                asking: Arc::new(Mutex::new(())),
            },
            PassphraseSource::Given(_) | PassphraseSource::None => PassphraseSource::None,
        };
        Self {
            path: path.into(),
            source,
        }
    }

    /// The file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The passphrase a new file is sealed with: only one given explicitly.
    pub fn new_file_passphrase(&self) -> Option<&str> {
        match &self.source {
            PassphraseSource::Given(p) => Some(p.as_str()),
            _ => None,
        }
    }

    /// The passphrase to open a file whose bytes are `raw`: `None` for a plain file, otherwise the
    /// given one or the prompt's answer (asked once).
    pub fn passphrase_for(&self, raw: &[u8]) -> io::Result<Option<&str>> {
        if !is_encrypted_wallet_bytes(raw) {
            return Ok(None);
        }
        match &self.source {
            PassphraseSource::None => Ok(None),
            PassphraseSource::Given(p) => Ok(Some(p.as_str())),
            PassphraseSource::Ask {
                prompt,
                answer,
                asking,
            } => {
                let _one_at_a_time = asking.lock().unwrap_or_else(|e| e.into_inner());
                if answer.get().is_none() {
                    let typed = prompt(&self.path)?;
                    let _ = answer.set(typed);
                }
                Ok(answer.get().map(ZeroizingPassphrase::as_str))
            }
        }
    }
}

impl Deref for WalletFile {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for WalletFile {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

/// Anything a wallet can be opened from: a [`WalletFile`], or a bare path (plain files only).
pub trait WalletSource {
    /// The wallet file's path.
    fn wallet_path(&self) -> &Path;
    /// The passphrase for a file whose bytes are `raw` ([`WalletFile::passphrase_for`]).
    fn passphrase_for(&self, raw: &[u8]) -> io::Result<Option<&str>>;
}

impl WalletSource for WalletFile {
    fn wallet_path(&self) -> &Path {
        &self.path
    }
    fn passphrase_for(&self, raw: &[u8]) -> io::Result<Option<&str>> {
        WalletFile::passphrase_for(self, raw)
    }
}

impl WalletSource for Path {
    fn wallet_path(&self) -> &Path {
        self
    }
    fn passphrase_for(&self, _raw: &[u8]) -> io::Result<Option<&str>> {
        Ok(None)
    }
}

impl WalletSource for PathBuf {
    fn wallet_path(&self) -> &Path {
        self
    }
    fn passphrase_for(&self, _raw: &[u8]) -> io::Result<Option<&str>> {
        Ok(None)
    }
}

/// Writes `bytes` to `path` through a temporary file and a rename, so a crash never leaves half a
/// wallet file, creating the folder first. A wallet file a newer version wrote is never replaced
/// ([`crate::duress_pin::write_wallet_file`]).
pub(crate) fn write_wallet_bytes(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    crate::duress_pin::write_wallet_file(path, bytes)
}

/// The bytes of a new wallet file holding `seed`: the two-slot `XCRENC06` file
/// ([`xcr_sdk::seal_paired_wallet`]) under `passphrase`, the same shape every app writes, or a
/// plain `XCRSEED1` file when there is none.
pub fn new_wallet_file_bytes(seed: &[u8; 32], passphrase: Option<&str>) -> io::Result<Vec<u8>> {
    match passphrase.filter(|p| !p.is_empty()) {
        Some(pw) => Ok(seal_paired_wallet(seed, pw)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?
            .to_vec()),
        None => {
            let mut buf = Vec::with_capacity(40);
            buf.extend_from_slice(&WALLET_FILE_MAGIC);
            buf.extend_from_slice(seed);
            Ok(buf)
        }
    }
}

/// Wallet-file bytes. A plain `XCRSEED1` file is the seed, so these are wiped on drop, including
/// when a function returns early.
struct WipedWalletBytes(Vec<u8>);

impl Drop for WipedWalletBytes {
    fn drop(&mut self) {
        xcr_sdk::wipe_vec(&mut self.0);
    }
}

impl Deref for WipedWalletBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

/// Saves `seed` as the new wallet file `wallet`: sealed in the two-slot `XCRENC06` format when
/// a passphrase was given for it ([`WalletFile::new_file_passphrase`]), so the seed never
/// touches the disk in the clear; a plain `XCRSEED1` file otherwise.
///
/// It never replaces a file that is already there (`init-wallet`, `recover`, `century-recover`,
/// `combine-backup` and every other command that makes a wallet). That file may hold the only
/// copy of a seed whose recovery words were never written down, and writing over it would
/// lose those funds for good. A file another user can read is refused without being opened, and
/// a file from a newer version of Credits gets that refusal instead ([`read_wallet_file`]).
pub fn save_wallet_seed(wallet: &WalletFile, seed: &[u8; 32]) -> io::Result<()> {
    let path = wallet.path();
    if fs::symlink_metadata(path).is_ok() {
        match read_wallet_file(path) {
            Ok(mut raw) => xcr_sdk::wipe_vec(&mut raw),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "{} already exists and may hold a wallet; it was left as it is. Choose another file name, or move the old file somewhere safe first (keep it until its recovery words are written down and checked)",
                path.display()
            ),
        ));
    }
    let bytes = WipedWalletBytes(new_wallet_file_bytes(seed, wallet.new_file_passphrase())?);
    write_wallet_bytes(wallet.path(), &bytes)
}

/// Opens the wallet file `wallet`.
///
/// - An older format ([`keystore_needs_upgrade`]) is written again as a two-slot `XCRENC06` file
///   once it has opened (a legacy file with a decoy stays until its duress PIN is set again: see
///   [`xcr_sdk::open_and_pair`]). The old file is kept beside it as `<name>.v<old>.bak`,
///   owner-only ([`migrate_wallet_file`]).
/// - A current encrypted file that opens deletes any such backup ([`forget_migration_backups`]).
/// - A file a newer version of Credits wrote is refused and left as it is ([`read_wallet_file`]).
pub fn open_wallet_file<W: WalletSource + ?Sized>(wallet: &W) -> io::Result<OpenedWallet> {
    let path = wallet.wallet_path();
    let raw = WipedWalletBytes(read_wallet_file(path)?);
    let pass = wallet.passphrase_for(&raw)?;
    match pass {
        Some(pw) if keystore_needs_upgrade(&raw) => {
            let (opened, upgraded) = open_and_pair(&raw, pw).map_err(keystore_err)?;
            if let Some(file) = upgraded {
                migrate_wallet_file(path, &raw, &file)?;
            }
            Ok(opened)
        }
        _ => {
            let opened = open_any_wallet(&raw, pass).map_err(keystore_err)?;
            if pass.is_some() {
                forget_migration_backups(path);
            }
            Ok(opened)
        }
    }
}

static CLI_NETWORK: Mutex<NetworkProfile> = Mutex::new(NetworkProfile::Mainnet);

/// Sets the network this `xcr-cli` run is for (`--testnet`, `--devnet`; mainnet otherwise). It
/// picks which of the wallet's keys every command uses ([`xcr_sdk::network_seed`]).
pub fn set_cli_network(network: NetworkProfile) {
    if let Ok(mut guard) = CLI_NETWORK.lock() {
        *guard = network;
    }
}

/// The network this run is for ([`set_cli_network`]); mainnet unless set.
pub fn cli_network() -> NetworkProfile {
    CLI_NETWORK
        .lock()
        .map(|g| *g)
        .unwrap_or(NetworkProfile::Mainnet)
}

/// What every signature this run makes commits to: its network and that network's genesis
/// ([`NetworkProfile::chain_domain`]). A signature made on one network is refused on any other.
pub fn cli_chain() -> xcr_primitives::ChainDomain {
    cli_network().chain_domain()
}

/// Where a wallet at `wallet_path` saves its peer list on the active network (`peers-<network>.txt`).
pub fn cli_wallet_peer_book_path(wallet_path: &Path) -> PathBuf {
    let network = cli_network();
    let dir = wallet_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    dir.join(format!("peers-{}.txt", network_file_name(network)))
}

const MAX_WALLET_PEER_PROBES_PER_PASS: usize = 6;
const WALLET_PEER_PROBE_TIMEOUT: Duration = Duration::from_millis(600);

/// Picks a live peer from `book` using deterministic failover ordering
/// ([`xcr_p2p::PeerBook::candidate_peers`]), persisting `succeeded`/`failed` outcomes via
/// [`xcr_p2p::PeerBook::save`] and triggering `reintroduce` if every cached candidate fails so
/// short-lived CLI wallets never get permanently trapped on dead peers (`H11`).
pub fn select_live_peer_from_book<F, I>(
    book: &mut xcr_p2p::PeerBook,
    entropy: &[u8; 32],
    mut probe: F,
    mut reintroduce: I,
) -> Option<SocketAddr>
where
    F: FnMut(SocketAddr) -> bool,
    I: FnMut(&mut xcr_p2p::PeerBook) -> usize,
{
    let candidates = book.candidate_peers(entropy);
    let mut probed_failed = Vec::new();
    for addr in candidates.into_iter().take(MAX_WALLET_PEER_PROBES_PER_PASS) {
        if probe(addr) {
            book.succeeded(addr);
            book.save();
            return Some(addr);
        }
        book.failed(addr);
        probed_failed.push(addr);
    }

    // Every cached peer tried in pass 1 failed: evict dead introduced peers from disk and
    // trigger fresh re-introduction before retrying new candidates.
    if !probed_failed.is_empty() {
        for &addr in &probed_failed {
            // Confirm consecutive failure threshold so dead introduced peers are dropped from
            // `peers-<network>.txt` instead of reloading fresh on the next CLI invocation.
            book.failed(addr);
            book.failed(addr);
        }
        book.save();
    }

    let _ = reintroduce(book);
    let refreshed = book.candidate_peers(entropy);
    for addr in refreshed
        .into_iter()
        .filter(|a| !probed_failed.contains(a))
        .take(MAX_WALLET_PEER_PROBES_PER_PASS)
    {
        if probe(addr) {
            book.succeeded(addr);
            book.save();
            return Some(addr);
        }
        book.failed(addr);
    }
    book.save();
    book.current(entropy)
}

fn reintroduce_peer_book(
    book: &mut xcr_p2p::PeerBook,
    file: &Path,
    network: NetworkProfile,
) -> usize {
    let seeds = xcr_p2p::resolve_network_bootstrap_peers(network, Duration::from_millis(1_500));
    if seeds.is_empty() {
        return book.introduce_over_rpc(Duration::from_secs(2));
    }
    let mut fresh = xcr_p2p::PeerBook::open(Some(file.to_path_buf()), &seeds);
    let learned = fresh.introduce_over_rpc(Duration::from_secs(2));
    *book = fresh;
    learned
}

/// Returns candidate nodes for `wallet_path` in failover priority order from its persisted
/// [`xcr_p2p::PeerBook`], running bootstrap introduction first when the book is short on peers.
pub fn cli_wallet_candidate_nodes(wallet_path: &Path) -> Vec<SocketAddr> {
    let network = cli_network();
    let file = cli_wallet_peer_book_path(wallet_path);
    let mut book = xcr_p2p::PeerBook::open(Some(file.clone()), &[]);
    if book.needs_introductions() {
        let _ = reintroduce_peer_book(&mut book, &file, network);
    }
    book.candidate_peers(&xcr_crypto::os_random_32())
}

/// Records an RPC peer outcome (`succeeded` or `failed`) in `wallet_path`'s persisted
/// [`xcr_p2p::PeerBook`] and saves it atomically (`H11`).
pub fn record_wallet_peer_outcome(wallet_path: &Path, addr: SocketAddr, succeeded: bool) {
    let file = cli_wallet_peer_book_path(wallet_path);
    let mut book = xcr_p2p::PeerBook::open(Some(file), &[]);
    if succeeded {
        book.succeeded(addr);
    } else {
        book.failed(addr);
    }
    book.save();
}

/// Executes `call` across candidate peers from `wallet_path`'s [`xcr_p2p::PeerBook`], recording
/// `succeeded`/`failed` outcomes to disk and triggering bootstrap re-introduction if all cached
/// peers fail (`H11`).
pub fn cli_wallet_call_with_failover<T, F>(
    wallet_path: &Path,
    mut call: F,
) -> io::Result<(SocketAddr, T)>
where
    F: FnMut(SocketAddr) -> io::Result<T>,
{
    let network = cli_network();
    let file = cli_wallet_peer_book_path(wallet_path);
    let mut book = xcr_p2p::PeerBook::open(Some(file.clone()), &[]);
    if book.needs_introductions() {
        let _ = reintroduce_peer_book(&mut book, &file, network);
    }
    let entropy = xcr_crypto::os_random_32();
    let mut last_err: Option<io::Error> = None;
    let mut tried = Vec::new();
    for addr in book
        .candidate_peers(&entropy)
        .into_iter()
        .take(MAX_WALLET_PEER_PROBES_PER_PASS)
    {
        match call(addr) {
            Ok(val) => {
                book.succeeded(addr);
                book.save();
                return Ok((addr, val));
            }
            Err(e) => {
                book.failed(addr);
                tried.push(addr);
                last_err = Some(e);
            }
        }
    }
    for &addr in &tried {
        book.failed(addr);
        book.failed(addr);
    }
    book.save();
    let _ = reintroduce_peer_book(&mut book, &file, network);
    for addr in book
        .candidate_peers(&entropy)
        .into_iter()
        .filter(|a| !tried.contains(a))
        .take(MAX_WALLET_PEER_PROBES_PER_PASS)
    {
        match call(addr) {
            Ok(val) => {
                book.succeeded(addr);
                book.save();
                return Ok((addr, val));
            }
            Err(e) => {
                book.failed(addr);
                last_err = Some(e);
            }
        }
    }
    book.save();
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotConnected,
            "no reachable peers in wallet peer book",
        )
    }))
}

/// The node a wallet at `wallet_path` talks to on this run's network, from its own list of nodes
/// saved beside the wallet (`peers-<network>.txt`, [`xcr_p2p::PeerBook`]). Tries multiple
/// candidate peers, records live/dead outcomes to disk, and triggers re-introduction when all
/// cached peers fail (`H11`).
pub fn cli_wallet_node(wallet_path: &Path) -> SocketAddr {
    let network = cli_network();
    let file = cli_wallet_peer_book_path(wallet_path);
    // Open with saved peers first so a wallet that already knows live community nodes never
    // touches bootstrap discovery unnecessarily.
    let mut book = xcr_p2p::PeerBook::open(Some(file.clone()), &[]);
    if book.needs_introductions() {
        let _ = reintroduce_peer_book(&mut book, &file, network);
    }
    let entropy = xcr_crypto::os_random_32();
    select_live_peer_from_book(
        &mut book,
        &entropy,
        |addr| rpc_call(addr, &NodeRpcRequest::GetStatus, WALLET_PEER_PROBE_TIMEOUT).is_ok(),
        |b| reintroduce_peer_book(b, &file, network),
    )
    .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 9400)))
}

/// Picks a bootstrap/community node for `network` using DNS seeds first (plus shuffled fallback
/// hints) without hardcoding index `0`. Used by CLI commands invoked with `--testnet`/`--mainnet`
/// before a wallet file path is known.
pub fn default_network_node(network: NetworkProfile) -> SocketAddr {
    let seeds = xcr_p2p::resolve_network_bootstrap_peers(network, Duration::from_millis(1_500));
    seeds
        .into_iter()
        .next()
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 9400)))
}

pub(crate) fn network_file_name(network: NetworkProfile) -> &'static str {
    match network {
        NetworkProfile::Mainnet => "mainnet",
        NetworkProfile::TestnetBeta => "testnet",
        NetworkProfile::LocalDevnet => "devnet",
    }
}

/// Returns the network-scoped sidecar path beside `wallet_path`:
/// `<stem>.<ext>` on `Mainnet`, `<stem>.testnet.<ext>` on `TestnetBeta`, and
/// `<stem>.devnet.<ext>` on `LocalDevnet`, so Testnet/Devnet history, subscriptions, pool caches,
/// receipts, deeds, and cancellable journals never collide with Mainnet state.
pub fn sidecar_path_for_network(wallet_path: &Path, network: NetworkProfile, ext: &str) -> PathBuf {
    match network {
        NetworkProfile::Mainnet => wallet_path.with_extension(ext),
        NetworkProfile::TestnetBeta => wallet_path.with_extension(format!("testnet.{ext}")),
        NetworkProfile::LocalDevnet => wallet_path.with_extension(format!("devnet.{ext}")),
    }
}

/// Network-scoped sidecar path for the active [`cli_network`].
pub fn cli_sidecar_path(wallet_path: &Path, ext: &str) -> PathBuf {
    sidecar_path_for_network(wallet_path, cli_network(), ext)
}

/// The seed `master_seed` gives on this run's network: what every key comes from.
///
/// Derived through [`xcr_sdk::wallet_keys::network_seed_zeroizing`]. The wiping temporary is
/// dropped here; the returned array is for callers that still take a plain seed.
pub fn cli_keys_seed(master_seed: &[u8; 32]) -> [u8; 32] {
    let seed = xcr_sdk::wallet_keys::network_seed_zeroizing(master_seed, cli_network());
    *seed.as_bytes()
}

/// Like [`load_wallet_seed_zeroizing`], also returning the unlocked [`SlotRole`] (`Alone`,
/// `Guarded`, or `Decoy`) so callers can isolate decoy sessions from real wallet sidecars (`H3`).
pub fn load_wallet_seed_with_role_zeroizing<W: WalletSource + ?Sized>(
    wallet: &W,
) -> io::Result<(ZeroizingSeed, SlotRole)> {
    let path = wallet.wallet_path();
    let (master, role) = load_master_seed_with_role_zeroizing(wallet)?;
    let seed = xcr_sdk::wallet_keys::network_seed_zeroizing(master.as_bytes(), cli_network());
    if !role.is_decoy() {
        crate::recipient_shield::register_shield_store(
            seed.as_bytes(),
            crate::recipient_shield::cli_co_pilot_path_for(path, seed.as_bytes()),
        );
    }
    // Every wallet, the same call: see `silent_sos::arm`.
    crate::silent_sos::arm(&crate::silent_sos::sos_kit_path(path), seed.as_bytes());
    Ok((seed, role))
}

/// [`load_wallet_seed`] kept in a [`ZeroizingSeed`]. The master seed it is derived from is wiped
/// before this returns.
pub fn load_wallet_seed_zeroizing<W: WalletSource + ?Sized>(
    wallet: &W,
) -> io::Result<ZeroizingSeed> {
    let (seed, _role) = load_wallet_seed_with_role_zeroizing(wallet)?;
    Ok(seed)
}

/// The wallet's seed on this run's network ([`cli_network`]). Every command that signs, receives
/// or shows an address uses this; only the recovery words, backups and the release key use the
/// master seed itself ([`load_master_seed`]).
///
/// Opening a wallet file also tells this process where that wallet keeps its new-recipient
/// shield settings ([`crate::recipient_shield::register_shield_store`]), so every send from it is
/// checked against them.
///
/// This copies the seed out of [`load_wallet_seed_zeroizing`] for callers that still take a plain
/// array. The temporary is wiped on drop; the returned copy is not.
pub fn load_wallet_seed<W: WalletSource + ?Sized>(wallet: &W) -> io::Result<[u8; 32]> {
    let seed = load_wallet_seed_zeroizing(wallet)?;
    Ok(*seed.as_bytes())
}

/// The wallet file's master seed and unlocked [`SlotRole`], wiped when dropped (`H3`).
///
/// Callers that inspect or mutate wallet sidecars MUST check `role.is_decoy()` and never read or
/// overwrite the real wallet's sidecars during a duress/decoy session.
pub fn load_master_seed_with_role_zeroizing<W: WalletSource + ?Sized>(
    wallet: &W,
) -> io::Result<(ZeroizingSeed, SlotRole)> {
    let opened = open_wallet_file(wallet)?;
    Ok((opened.seed, opened.role))
}

/// The wallet file's master seed, the same on every network, wiped when dropped.
///
/// For the recovery words, backups and the release key only; keys come from [`load_wallet_seed`].
/// [`load_master_seed`] copies this out for callers that still take a plain array.
pub fn load_master_seed_zeroizing<W: WalletSource + ?Sized>(
    wallet: &W,
) -> io::Result<ZeroizingSeed> {
    let (seed, _role) = load_master_seed_with_role_zeroizing(wallet)?;
    Ok(seed)
}

/// The wallet file's master seed, the same on every network. For the recovery words, backups and
/// the release key only; keys come from [`load_wallet_seed`].
///
/// This copies the seed out of [`load_master_seed_zeroizing`] for callers that still take a plain
/// array. The temporary is wiped on drop; the returned copy is not.
pub fn load_master_seed<W: WalletSource + ?Sized>(wallet: &W) -> io::Result<[u8; 32]> {
    let seed = load_master_seed_zeroizing(wallet)?;
    Ok(*seed.as_bytes())
}

/// Opens the wallet file at `path` with `password` (plain, one-slot or two-slot), returning a
/// `ZeroizingSeed` that scrubs RAM on `Drop`. It never rewrites the file.
pub fn load_wallet_seed_with_password(
    path: &Path,
    password: Option<&str>,
) -> io::Result<ZeroizingSeed> {
    let raw = WipedWalletBytes(read_wallet_file(path)?);
    open_any_wallet(&raw, password)
        .map(|o| o.seed)
        .map_err(keystore_err)
}

/// Encrypts the wallet file `wallet` under `new_password`, or changes its password.
///
/// A two-slot file keeps both slots: only the slot `wallet`'s passphrase opens is sealed again,
/// so a decoy in the other slot keeps opening ([`xcr_sdk::reseal_slot`]). Any other file (plain,
/// one-slot, or older) becomes a two-slot `XCRENC06` file with random bytes in the other slot,
/// the same shape every wallet file has. Written through a temporary file and a rename.
pub fn cli_encrypt_wallet_file(wallet: &WalletFile, new_password: &str) -> io::Result<()> {
    if new_password.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the new passphrase must not be empty",
        ));
    }
    let raw = WipedWalletBytes(read_wallet_file(wallet.path())?);
    let opened = open_any_wallet(&raw, wallet.passphrase_for(&raw)?).map_err(keystore_err)?;
    let mut file = match opened.slot {
        Some(slot) if is_paired_wallet_bytes(&raw) => reseal_slot(
            &raw,
            slot,
            opened.seed.as_bytes(),
            new_password,
            opened.role,
        )
        .map_err(keystore_err)?,
        _ => {
            debug_assert_eq!(opened.role, SlotRole::Alone);
            seal_paired_wallet(opened.seed.as_bytes(), new_password).map_err(keystore_err)?
        }
    };
    let written = write_wallet_bytes(wallet.path(), &file);
    xcr_sdk::wipe_bytes(&mut file);
    written
}

/// Writes the seed of the encrypted wallet file `wallet` to a new plain `XCRSEED1` file at `out`.
///
/// The encrypted file is never touched. `out` must not exist yet (so nothing, least of all the
/// encrypted original, is overwritten). The new file is created private to this user on Windows
/// and on Unix ([`xcr_sdk::owner_only::write_owner_only_file`]).
pub fn cli_decrypt_wallet_file(wallet: &WalletFile, out: &Path) -> io::Result<()> {
    let raw = WipedWalletBytes(read_wallet_file(wallet.path())?);
    if !is_encrypted_wallet_bytes(&raw) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not encrypted", wallet.path().display()),
        ));
    }
    let same = out == wallet.path()
        || matches!(
            (fs::canonicalize(out), fs::canonicalize(wallet.path())),
            (Ok(a), Ok(b)) if a == b
        );
    if same || out.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "{} already exists; name a new file for the decrypted copy",
                out.display()
            ),
        ));
    }
    let opened = open_any_wallet(&raw, wallet.passphrase_for(&raw)?).map_err(keystore_err)?;
    let plain = WipedWalletBytes(new_wallet_file_bytes(opened.seed.as_bytes(), None)?);
    xcr_sdk::owner_only::write_owner_only_file(out, &plain)
}

/// Reads and decrypts the local AEAD-encrypted `<wallet>.history` receipt log.
/// When opened under a duress PIN (`SlotRole::Decoy`), returns an empty log without touching the
/// real wallet's sidecar (`H3`).
pub fn cli_read_activity_history(wallet_path: &WalletFile) -> io::Result<Vec<ActivityEntry>> {
    let (master, role) = load_wallet_seed_with_role_zeroizing(wallet_path)?;
    if role.is_decoy() {
        return Ok(Vec::new());
    }
    let log =
        EncryptedActivityLog::load(&cli_sidecar_path(wallet_path, "history"), master.as_bytes());
    Ok(log.entries().to_vec())
}

/// Signs an `xcrown1_` proof that this wallet controls its account address, for an exchange that
/// must check a self-hosted wallet (`docs/FINANCIAL_REGULATION.md` 2.2).
pub fn cli_prove_address(
    wallet_path: &WalletFile,
    challenge: &str,
) -> io::Result<(Address, String)> {
    let master = load_wallet_seed_zeroizing(wallet_path)?;
    let proof = xcr_sdk::prove_account_ownership(&crate::cli_chain(), master.as_bytes(), challenge)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    Ok((
        xcr_sdk::wallet_keys::account_keypair(master.as_bytes()).address(),
        proof,
    ))
}

/// Whether a wallet file's seed is safe to keep (see `xcr_sdk::is_current_seed`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedCheck {
    /// The wallet's account address.
    pub address: Address,
    /// `true` if the seed carries this version's mark. `false` means an earlier build made it and
    /// it may be guessable: move the money to a new wallet.
    pub current: bool,
    /// `true` if the file is an old keystore whose clear-text salt is half the seed.
    pub file_leaks_seed: bool,
}

/// Checks whether the wallet at `wallet_path` was made by this version or by an earlier build
/// whose seeds can be guessed.
pub fn cli_check_seed(wallet_path: &WalletFile) -> io::Result<SeedCheck> {
    let raw = WipedWalletBytes(read_wallet_file(wallet_path)?);
    let seed = load_master_seed_zeroizing(wallet_path)?;
    let keys = xcr_sdk::wallet_keys::network_seed_zeroizing(seed.as_bytes(), cli_network());
    Ok(SeedCheck {
        address: xcr_sdk::account_keypair(keys.as_bytes()).address(),
        current: xcr_sdk::is_current_seed(seed.as_bytes()),
        file_leaks_seed: xcr_sdk::keystore_leaks_seed(&raw, seed.as_bytes()),
    })
}

/// What [`cli_move_wallet`] did.
#[derive(Clone, Debug)]
pub struct MoveWalletReport {
    /// The new wallet's account address.
    pub new_address: Address,
    /// The new wallet's printable 24-word card, when this call created it. `None` when an earlier,
    /// interrupted move had already created it: its words were shown then.
    pub new_words_card: Option<String>,
    /// How much was moved; zero if the old wallet held nothing spendable.
    pub moved: Amount,
}

/// Replaces the wallet `old_wallet` with a new one, `new_wallet`, and moves its money across
/// ([`cli_move_to_new_wallet_with_seeds`]). The new wallet gets a fresh seed with this version's
/// mark, sealed in the two-slot format under `new_wallet`'s passphrase when one is given.
///
/// Safe to run again after a failure: an existing `new_path` holding a current seed is reused, so
/// the money never goes to a wallet whose words weren't shown.
pub fn cli_move_wallet(
    old_wallet: &WalletFile,
    new_wallet: &WalletFile,
    node_addr: SocketAddr,
) -> io::Result<MoveWalletReport> {
    let new_path = new_wallet.path();
    let old_seed = load_wallet_seed_zeroizing(old_wallet)?;
    let (new_master, created) = if new_path.exists() {
        let seed = load_master_seed_zeroizing(new_wallet)?;
        if !xcr_sdk::is_current_seed(seed.as_bytes()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{} was also made by an earlier build; choose a new file name",
                    new_path.display()
                ),
            ));
        }
        (seed, false)
    } else {
        let mut fresh = xcr_sdk::new_master_seed();
        let seed = ZeroizingSeed::new(fresh);
        xcr_sdk::wipe_bytes(&mut fresh);
        // Written encrypted from the start: the seed never touches the disk in the clear.
        save_wallet_seed(new_wallet, seed.as_bytes())?;
        (seed, true)
    };
    let new_seed =
        xcr_sdk::wallet_keys::network_seed_zeroizing(new_master.as_bytes(), cli_network());
    if old_seed.as_bytes() == new_seed.as_bytes() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the old and new wallet files hold the same seed",
        ));
    }
    let spendable = match rpc_call(
        node_addr,
        &NodeRpcRequest::GetAccount {
            address: xcr_sdk::account_keypair(old_seed.as_bytes()).address(),
        },
        DEFAULT_RPC_TIMEOUT,
    )? {
        NodeRpcResponse::AccountInfo { balance, .. } => balance,
        _ => Amount::ZERO,
    };
    let moved = cli_move_to_new_wallet_with_seeds(
        old_seed.as_bytes(),
        new_seed.as_bytes(),
        spendable,
        node_addr,
    )
    .map_err(|e| match e {
        SafeSendError::Network(e) => e,
        SafeSendError::Rejected(m) => io::Error::other(m),
    })?;
    Ok(MoveWalletReport {
        new_address: xcr_sdk::account_keypair(new_seed.as_bytes()).address(),
        new_words_card: created.then(|| xcr_sdk::format_backup_card_24(new_master.as_bytes())),
        moved,
    })
}

/// Initializes a new local wallet seed file and registers its `Spending Account` key
/// on `node_addr` with an initial devnet worker grant (`20.000000 XCR`) and the protocol's
/// default daily limit (`DEFAULT_ACCOUNT_DAILY_LIMIT`).
pub fn cli_init_wallet(
    wallet_path: &WalletFile,
    mut seed_entropy: [u8; 32],
    node_addr: SocketAddr,
) -> io::Result<(Address, NodeRpcResponse)> {
    let seed = ZeroizingSeed::new(seed_entropy);
    xcr_sdk::wipe_bytes(&mut seed_entropy);
    save_wallet_seed(wallet_path, seed.as_bytes())?;
    let grant_from_miner = Amount::from_credits(20).unwrap();
    let daily_limit = xcr_primitives::DEFAULT_ACCOUNT_DAILY_LIMIT;
    let keys = xcr_sdk::wallet_keys::network_seed_zeroizing(seed.as_bytes(), cli_network());
    let (address, public_key, signature) = xcr_sdk::sign_account_registration(
        &cli_chain(),
        keys.as_bytes(),
        daily_limit,
        grant_from_miner,
    );
    let req = NodeRpcRequest::RegisterAccount {
        address,
        public_key,
        grant_from_miner,
        daily_limit,
        signature,
    };
    let resp = rpc_call(node_addr, &req, DEFAULT_RPC_TIMEOUT)?;
    Ok((address, resp))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xcr-wallet-file-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A file as the standard library writes it: on Unix mode `0644`, on Windows the folder's
    /// inherited access list. Either way it is not private to this user alone.
    fn loose_file(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
        }
        assert!(
            !xcr_sdk::owner_only::is_owner_only(path),
            "the loose file was private, so this test did not exercise the refusal"
        );
    }

    #[test]
    fn a_wallet_file_other_users_can_read_is_not_opened_or_replaced() {
        let dir = scratch("loose");
        let path = dir.join("loose.wallet");
        let seed = [0x11u8; 32];
        let bytes = new_wallet_file_bytes(&seed, None).unwrap();
        loose_file(&path, &bytes);

        let err = read_wallet_file(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        let err = load_master_seed(&WalletFile::new(&path)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        let err = crate::duress_pin::write_wallet_file(&path, b"replacement").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        assert_eq!(fs::read(&path).unwrap(), bytes);

        let sealed = new_wallet_file_bytes(&seed, Some("secret phrase")).unwrap();
        let loose_sealed = dir.join("loose-sealed.wallet");
        loose_file(&loose_sealed, &sealed);
        let dest = dir.join("should-not-exist.wallet");
        let wallet = WalletFile::with_passphrase(
            &loose_sealed,
            ZeroizingPassphrase::new("secret phrase".to_owned()),
        );
        let err = cli_decrypt_wallet_file(&wallet, &dest).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        assert!(!dest.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_private_wallet_round_trips_through_a_wiping_seed_and_decrypts_private() {
        let dir = scratch("private");
        let seed = [0x5au8; 32];
        let plain_path = dir.join("plain.wallet");
        save_wallet_seed(&WalletFile::new(&plain_path), &seed).unwrap();
        assert!(xcr_sdk::owner_only::is_owner_only(&plain_path));
        let loaded = load_master_seed_zeroizing(&WalletFile::new(&plain_path)).unwrap();
        assert_eq!(loaded.as_bytes(), &seed);
        assert_eq!(
            load_master_seed(&WalletFile::new(&plain_path)).unwrap(),
            seed
        );
        let net = load_wallet_seed_zeroizing(&WalletFile::new(&plain_path)).unwrap();
        assert_eq!(
            *net.as_bytes(),
            *xcr_sdk::wallet_keys::network_seed_zeroizing(&seed, cli_network()).as_bytes()
        );
        assert_eq!(
            load_wallet_seed(&WalletFile::new(&plain_path)).unwrap(),
            *net.as_bytes()
        );

        let enc_path = dir.join("sealed.wallet");
        let wallet = WalletFile::with_passphrase(
            &enc_path,
            ZeroizingPassphrase::new("correct horse".to_owned()),
        );
        save_wallet_seed(&wallet, &seed).unwrap();
        let out = dir.join("decrypted.wallet");
        cli_decrypt_wallet_file(&wallet, &out).unwrap();
        assert!(xcr_sdk::owner_only::is_owner_only(&out));
        assert_eq!(load_master_seed(&WalletFile::new(&out)).unwrap(), seed);
        let err = cli_decrypt_wallet_file(&wallet, &out).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{err}");
        assert_eq!(load_master_seed(&WalletFile::new(&out)).unwrap(), seed);

        let mut newer = new_wallet_file_bytes(&seed, None).unwrap();
        newer[..8].copy_from_slice(b"XCRSEED2");
        let newer_path = dir.join("newer.wallet");
        xcr_sdk::owner_only::write_owner_only_file(&newer_path, &newer).unwrap();
        let err = read_wallet_file(&newer_path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported, "{err}");
        assert_eq!(fs::read(&newer_path).unwrap(), newer);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn decoy_slot_role_propagates_and_isolates_real_wallet_sidecars() {
        let dir = scratch("decoy-isolation");
        let path = dir.join("guarded.wallet");
        let real_seed = xcr_sdk::new_master_seed();
        let real_wallet = WalletFile::with_passphrase(
            &path,
            ZeroizingPassphrase::new("real-strong-passphrase".to_owned()),
        );
        save_wallet_seed(&real_wallet, &real_seed).unwrap();
        let decoy_seed =
            crate::duress_pin::set_duress_pin(&path, "real-strong-passphrase", "98765432", None)
                .unwrap();
        let decoy_wallet =
            WalletFile::with_passphrase(&path, ZeroizingPassphrase::new("98765432".to_owned()));

        let (loaded_real, real_role) = load_master_seed_with_role_zeroizing(&real_wallet).unwrap();
        assert_eq!(loaded_real.as_bytes(), &real_seed);
        assert_eq!(real_role, SlotRole::Guarded);

        let (loaded_decoy, decoy_role) =
            load_master_seed_with_role_zeroizing(&decoy_wallet).unwrap();
        assert_eq!(loaded_decoy.as_bytes(), &decoy_seed);
        assert_eq!(decoy_role, SlotRole::Decoy);

        // Seed real wallet history, pooltarget, and handlepins sidecars.
        let (real_net, _) = load_wallet_seed_with_role_zeroizing(&real_wallet).unwrap();
        let hist_path = cli_sidecar_path(&path, "history");
        let seg0_of = |base: &Path| {
            base.with_file_name(format!(
                "{}.seg.000000",
                base.file_name().unwrap().to_string_lossy()
            ))
        };
        EncryptedActivityLog::append_and_persist(
            &hist_path,
            real_net.as_bytes(),
            "received",
            Amount::from_credits(77).unwrap(),
            "ref-real-1",
            "secret salary",
        );
        let hist_seg0 = seg0_of(&hist_path);
        let hist_before = fs::read(&hist_seg0).unwrap();

        crate::private_default::cli_save_pool_target(
            &real_wallet,
            Amount::from_credits(50).unwrap(),
        )
        .unwrap();
        let target_before = fs::read(crate::private_default::pool_target_path(&path)).unwrap();

        let alice_uri = xcr_sdk::stealth_keypair(&[0x44; 32])
            .meta_address()
            .to_uri();
        crate::handles::check_or_record_handle_tofu_pin(
            &path,
            "alice",
            &Address::from_bytes([0x12; 32]),
            &alice_uri,
            5,
        )
        .unwrap();
        let pins_seg0 = seg0_of(&crate::handles::handle_pins_path(&path));
        let pins_before = fs::read(&pins_seg0).unwrap();

        // Decoy session must neither expose nor overwrite real wallet sidecars.
        assert!(cli_read_activity_history(&decoy_wallet).unwrap().is_empty());
        assert_eq!(
            crate::private_default::cli_load_pool_target(&decoy_wallet).unwrap(),
            None
        );
        crate::private_default::cli_save_pool_target(
            &decoy_wallet,
            Amount::from_credits(1).unwrap(),
        )
        .unwrap();
        assert!(
            crate::handles::cli_load_handle_pins(&decoy_wallet)
                .unwrap()
                .is_empty()
        );

        assert_eq!(fs::read(&hist_seg0).unwrap(), hist_before);
        assert_eq!(
            fs::read(crate::private_default::pool_target_path(&path)).unwrap(),
            target_before
        );
        assert_eq!(fs::read(&pins_seg0).unwrap(), pins_before);

        // Real wallet still sees its intact sidecars.
        assert_eq!(cli_read_activity_history(&real_wallet).unwrap().len(), 1);
        assert_eq!(
            crate::private_default::cli_load_pool_target(&real_wallet).unwrap(),
            Some(Amount::from_credits(50).unwrap())
        );
        assert_eq!(
            crate::handles::cli_load_handle_pins(&real_wallet)
                .unwrap()
                .len(),
            1
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_book_failover_evicts_dead_peers_and_reintroduces_live_peer() {
        let dir = scratch("peer-failover");
        let file = dir.join("peers-mainnet.txt");
        let seed_a: SocketAddr = "127.0.0.1:19501".parse().unwrap();
        let dead_1: SocketAddr = "127.0.0.1:19502".parse().unwrap();
        let dead_2: SocketAddr = "127.0.0.1:19503".parse().unwrap();
        let live_3: SocketAddr = "127.0.0.1:19504".parse().unwrap();

        let mut book = xcr_p2p::PeerBook::open(Some(file.clone()), &[seed_a]);
        book.introduce(|_| Some(vec![dead_1, dead_2]));
        assert!(book.known().iter().any(|(a, _)| *a == dead_1));
        assert!(book.known().iter().any(|(a, _)| *a == dead_2));

        let mut reintroduced = false;
        let picked = select_live_peer_from_book(
            &mut book,
            &[0x42; 32],
            |addr| addr == live_3,
            |b| {
                reintroduced = true;
                b.introduce(|_| Some(vec![live_3]))
            },
        );
        assert!(
            reintroduced,
            "expected re-introduction after all cached peers failed"
        );
        assert_eq!(picked, Some(live_3));

        // Reload from disk: dead introduced peers were evicted and the live peer persisted.
        let reloaded = xcr_p2p::PeerBook::open(Some(file), &[]);
        let known: Vec<SocketAddr> = reloaded.known().into_iter().map(|(a, _)| a).collect();
        assert!(
            !known.contains(&dead_1),
            "dead_1 should be evicted: {known:?}"
        );
        assert!(
            !known.contains(&dead_2),
            "dead_2 should be evicted: {known:?}"
        );
        assert!(
            known.contains(&live_3),
            "live_3 should be persisted: {known:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
