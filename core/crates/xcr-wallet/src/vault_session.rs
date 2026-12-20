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

//! Cohesive Deep Module for sovereign wallet custody, explicit network scoping, type-enforced
//! duress (`Primary` vs `Decoy`) sidecar isolation, exhaustive sidecar cleanup, and automatic
//! rotated-account signing ([`WalletVault`], [`WalletSession`], [`ActiveAccount`]).
//!
//! Eliminates process-global `cli_network()` races, `SEED_STEALTH_CURSORS` global mutable state,
//! duress sidecar leakage, and hardcoded Genesis `account_keypair(seed)` lockouts across all
//! wallet operations.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use xcr_consensus::NetworkProfile;
use xcr_crypto::custody_codecs::sidecars::{
    AccountBindingRecord, decode_account_binding, decode_stealth_cursor,
    decode_stealth_pending_seqs, encode_account_binding, encode_stealth_cursor,
    encode_stealth_pending_seqs,
};
use xcr_crypto::{Keypair, PublicKey, SignatureScheme};
use xcr_p2p::NodeRpcRequest;
use xcr_primitives::{Address, Amount, ChainDomain, Hash32, MIN_BASE_FEE_BITS, TransactionKind};
use xcr_sdk::{
    RotatedAccountBinding, SlotRole, open_untrusted_keystore_v6, open_untrusted_wallet_bytes,
};
use xcr_secrets::owner_only::{read_owner_only_file, write_owner_only_file};
use xcr_secrets::{ZeroizingBytes, ZeroizingSeed};

use crate::duress_pin::keystore_io_err;
use crate::node_rpc::{FeeMarketSnapshot, cli_get_fee_market};
use crate::shielded_pool_engine::ShieldedPoolEngine;
use crate::stealth_sync_engine::StealthSyncEngine;
use crate::wallet_file::{
    WalletFile, network_file_name, new_wallet_file_bytes, open_wallet_file,
    sidecar_path_for_network, write_wallet_bytes,
};

/// Type-enforced isolation scope for every wallet sidecar file or directory.
///
/// A [`WalletSession`] opened under a duress PIN (`SlotRole::Decoy`) carries
/// [`SidecarScope::Decoy`], making it structurally impossible to read or overwrite the primary
/// wallet's `.accountbinding`, `.fors-leaves`, `.history`, `.copilot`, `.handlepins`,
/// `.stealthcursor`, `.stealthpending`, `.stealthoutbox`, `.poolcache`, `.rootpin`, or guardian
/// state, and ensuring zero second-slot forensic tells ever appear beside the wallet file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SidecarScope {
    /// Primary real wallet (`SlotRole::Alone` or `SlotRole::Guarded`).
    Primary,
    /// Duress decoy session (`SlotRole::Decoy`): every sidecar is redirected into an isolated
    /// owner-only scratch directory keyed by `(net_seed, wallet_path)` inside `std::env::temp_dir()`.
    Decoy { slot_dir: PathBuf },
}

impl SidecarScope {
    /// Computes the canonical [`SidecarScope`] for `(wallet_path, net_seed, role)`.
    pub fn for_role(wallet_path: &Path, net_seed: &[u8; 32], role: SlotRole) -> Self {
        if !role.is_decoy() {
            return Self::Primary;
        }
        Self::Decoy {
            slot_dir: crate::wallet_file::decoy_slot_dir(wallet_path, net_seed),
        }
    }

    #[inline]
    pub fn is_primary(&self) -> bool {
        matches!(self, Self::Primary)
    }

    #[inline]
    pub fn is_decoy(&self) -> bool {
        matches!(self, Self::Decoy { .. })
    }

    /// Resolves the scoped sidecar path for `kind` on `network` relative to `wallet_path`.
    pub fn resolve_path(
        &self,
        wallet_path: &Path,
        network: NetworkProfile,
        kind: SidecarKind,
    ) -> PathBuf {
        match self {
            Self::Primary => kind.path_for(wallet_path, network),
            Self::Decoy { slot_dir } => {
                let stem = wallet_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("wallet");
                let anchor = slot_dir.join(stem);
                kind.path_for(&anchor, network)
            }
        }
    }
}

/// Exhaustive enumeration of EVERY sidecar file or directory created beside a Credits wallet file.
///
/// Adding any new wallet sidecar MUST add a variant here and include it in [`SidecarKind::ALL`] so
/// both [`SidecarScope`] duress isolation and [`WalletVault::wipe_all_sidecars`] /
/// [`WalletVault::restore_wallet`] remain exhaustive by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SidecarKind {
    /// Rotated post-quantum account binding (`XCRABND1`, `<wallet>.accountbinding`).
    AccountBinding,
    /// Stealth scan sequence cursor (`XCRSCUR1`, `<wallet>.stealthcursor`).
    StealthCursor,
    /// Matched-but-unclaimed stealth receive sequence set (`XCRSPND1`, `<wallet>.stealthpending`).
    StealthPending,
    /// Durable outbound pending `AnnounceStealthOutputV3` journal (`<wallet>.stealthoutbox`).
    StealthOutbox,
    /// Rolling 4 MiB AEAD shielded-pool scan cache (`XCRSC02\0` / `.seg.*`, `<wallet>.poolcache`).
    PoolScanCache,
    /// Shielded-pool wallet birthday epoch hint (`<wallet>.poolbirthday`).
    PoolBirthday,
    /// Private-default pool target balance (`<wallet>.pooltarget`).
    PoolTarget,
    /// Rolling 4 MiB AEAD encrypted activity history (`XCRHIST2` / `.seg.*`, `<wallet>.history`).
    History,
    /// Monotonic non-loopback node root pin (`XCRRPIN1`, `<wallet>.rootpin`).
    RootPin,
    /// AEAD-sealed recurring subscriptions (`XCRSUBS2`, `<wallet>.subs`).
    Subscriptions,
    /// Metered cheque counter book (`<wallet>.meters`).
    Meters,
    /// AEAD-sealed new-recipient shield / co-pilot book (`XCRCOPL2`, `<wallet>.copilot`).
    Copilot,
    /// Rolling segmented TOFU `@handle.xcr` key pins (`<wallet>.handlepins`).
    HandlePins,
    /// Pending `@handle.xcr` registration state (`<wallet>.pending_handle`).
    PendingHandle,
    /// Local handle aliases book (`<wallet>.aliases`).
    Aliases,
    /// Local wallet contacts book (`<wallet>.contacts`).
    Contacts,
    /// Durable write-before-sign FORS escape-key leaf store directory (`<wallet>.fors-leaves`).
    ForsLeaves,
    /// Colocated guardian key directory (`guardian/`).
    GuardianDir,
    /// Silent SOS duress alert kit (`<wallet>.sos`).
    SosKit,
    /// Silent SOS guardian alert book (`<wallet>.sosguard`).
    SosGuard,
    /// Free-transfer weekly slot counter (`<wallet>.freeslots`).
    FreeSlots,
    /// Scoped companion pairing grant (`<wallet>.paired_grant`).
    PairedGrant,
    /// Segmented cash-links book (`<wallet>.cashlinks` / `.seg.*`).
    CashLinks,
    /// Merchant travel-rule profile (`travel-rule-<tag>.xcr`).
    TravelRule,
    /// Segmented merchant payment receipts book (`receipts-<network>-<tag>.xcr` / `.seg.*`).
    Receipts,
    /// Sealed vault withdrawal ledger (`vault-ledger.xcr`).
    VaultLedger,
    /// Sealed group-tabs ledger (`<wallet>.grouptabs`).
    GroupTabs,
    /// Local deeds journal (`<wallet>.deeds` / `.seg.*` / `deeds-<tag>-<network>.dat`).
    DeedsJournal,
    /// Cancellable transfers journal (`<wallet>.cancellable` / `.seg.*` / `cancellable-<tag>-<network>.dat`).
    CancellableJournal,
    /// HTLC swap preimage journal (`swap-secrets.xcr`).
    SwapSecrets,
    /// Persisted P2P peer book (`peers-<network>.txt`).
    PeerBook,
    /// Keystore migration backup files (`<wallet>.v*.bak`).
    MigrationBackups,
}

impl SidecarKind {
    /// Exhaustive list of EVERY wallet sidecar kind.
    pub const ALL: &'static [SidecarKind] = &[
        Self::AccountBinding,
        Self::StealthCursor,
        Self::StealthPending,
        Self::StealthOutbox,
        Self::PoolScanCache,
        Self::PoolBirthday,
        Self::PoolTarget,
        Self::History,
        Self::RootPin,
        Self::Subscriptions,
        Self::Meters,
        Self::Copilot,
        Self::HandlePins,
        Self::PendingHandle,
        Self::Aliases,
        Self::Contacts,
        Self::ForsLeaves,
        Self::GuardianDir,
        Self::SosKit,
        Self::SosGuard,
        Self::FreeSlots,
        Self::PairedGrant,
        Self::CashLinks,
        Self::TravelRule,
        Self::Receipts,
        Self::VaultLedger,
        Self::GroupTabs,
        Self::DeedsJournal,
        Self::CancellableJournal,
        Self::SwapSecrets,
        Self::PeerBook,
        Self::MigrationBackups,
    ];

    /// Extension or filename stem associated with this sidecar kind.
    pub const fn extension(self) -> &'static str {
        match self {
            Self::AccountBinding => "accountbinding",
            Self::StealthCursor => "stealthcursor",
            Self::StealthPending => "stealthpending",
            Self::StealthOutbox => "stealthoutbox",
            Self::PoolScanCache => "poolcache",
            Self::PoolBirthday => "poolbirthday",
            Self::PoolTarget => "pooltarget",
            Self::History => "history",
            Self::RootPin => "rootpin",
            Self::Subscriptions => "subs",
            Self::Meters => "meters",
            Self::Copilot => "copilot",
            Self::HandlePins => "handlepins",
            Self::PendingHandle => "pending_handle",
            Self::Aliases => "aliases",
            Self::Contacts => "contacts",
            Self::ForsLeaves => "fors-leaves",
            Self::GuardianDir => "guardian",
            Self::SosKit => "sos",
            Self::SosGuard => "sosguard",
            Self::FreeSlots => "freeslots",
            Self::PairedGrant => "paired_grant",
            Self::CashLinks => "cashlinks",
            Self::TravelRule => "travel-rule",
            Self::Receipts => "receipts",
            Self::VaultLedger => "vault-ledger.xcr",
            Self::GroupTabs => "grouptabs",
            Self::DeedsJournal => "deeds",
            Self::CancellableJournal => "cancellable",
            Self::SwapSecrets => "swap-secrets.xcr",
            Self::PeerBook => "peers",
            Self::MigrationBackups => "bak",
        }
    }

    /// Returns `true` if this sidecar is a directory rather than a regular file.
    pub const fn is_directory(self) -> bool {
        matches!(self, Self::ForsLeaves | Self::GuardianDir)
    }

    /// Returns `true` if this sidecar may have rolling `.seg.*` / `.seg.idx` / `.seg.lock` files.
    pub const fn is_segmented(self) -> bool {
        matches!(
            self,
            Self::PoolScanCache
                | Self::History
                | Self::HandlePins
                | Self::DeedsJournal
                | Self::CancellableJournal
                | Self::CashLinks
                | Self::Receipts
        )
    }

    /// Resolves the canonical path for this sidecar beside `wallet_path` on `network`.
    pub fn path_for(self, wallet_path: &Path, network: NetworkProfile) -> PathBuf {
        let dir = wallet_path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        match self {
            // `RB2-M01`: Matches `node_rpc::root_pin_path` (`<wallet>.rootpin` across ALL networks).
            Self::RootPin => {
                let mut name = wallet_path.as_os_str().to_owned();
                name.push(".rootpin");
                PathBuf::from(name)
            }
            // `RB2-M01`: Explicit `network` (never process-global `cli_network()`) and `.sos`.
            Self::SosKit => sidecar_path_for_network(wallet_path, network, "sos"),
            Self::TravelRule => dir.join("travel-rule.xcr"),
            Self::Receipts => dir.join(format!("receipts-{}.xcr", network_file_name(network))),
            Self::GuardianDir => dir.join("guardian"),
            Self::VaultLedger => dir.join(xcr_sdk::VAULT_LEDGER_FILE),
            Self::SwapSecrets => dir.join("swap-secrets.xcr"),
            Self::PeerBook => dir.join(format!("peers-{}.txt", network_file_name(network))),
            Self::MigrationBackups => {
                let mut name = wallet_path.as_os_str().to_owned();
                name.push(".bak");
                PathBuf::from(name)
            }
            other => sidecar_path_for_network(wallet_path, network, other.extension()),
        }
    }

    /// Exhaustively removes this sidecar (including rolling `.seg.*`, `.seg.idx`, `.seg.lock`,
    /// `.lock`, tag-suffixed merchant/journal files, and `.v*.bak` migration companions) for
    /// `wallet_path` on `network`.
    pub fn remove_at(self, wallet_path: &Path, network: NetworkProfile) -> io::Result<usize> {
        let mut removed = 0usize;
        let wallet_dir = wallet_path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let remove_matching_in_dir =
            |dir: &Path, pred: &dyn Fn(&str) -> bool| -> io::Result<usize> {
                let mut count = 0usize;
                if let Ok(entries) = fs::read_dir(dir) {
                    for entry in entries.flatten() {
                        let fname = entry.file_name();
                        let s = fname.to_string_lossy();
                        if pred(&s) {
                            match fs::remove_file(entry.path()) {
                                Ok(()) => count += 1,
                                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                                Err(e) => return Err(e),
                            }
                        }
                    }
                }
                Ok(count)
            };

        if self == Self::MigrationBackups {
            let direct = self.path_for(wallet_path, network);
            match fs::remove_file(&direct) {
                Ok(()) => removed += 1,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            let mut migrate_lock = wallet_path.as_os_str().to_owned();
            migrate_lock.push(".migrate.lock");
            match fs::remove_file(PathBuf::from(migrate_lock)) {
                Ok(()) => removed += 1,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            if let Some(base_name) = wallet_path.file_name().and_then(|n| n.to_str()) {
                let prefix = format!("{base_name}.v");
                removed += remove_matching_in_dir(wallet_dir, &|s| {
                    s.starts_with(&prefix) && s.ends_with(".bak")
                })?;
            }
            return Ok(removed);
        }

        if self == Self::TravelRule {
            removed += remove_matching_in_dir(wallet_dir, &|s| {
                (s.starts_with("travel-rule-") || s.starts_with("travel-rule.xcr"))
                    && (s.ends_with(".xcr") || s.ends_with(".xcr.lock"))
            })?;
            return Ok(removed);
        }

        if self == Self::Receipts {
            let net = network_file_name(network);
            let primary_prefix = format!("receipts-{net}-");
            let anchor_prefix = format!("receipts-{net}.xcr");
            removed += remove_matching_in_dir(wallet_dir, &|s| {
                let matches_net = s.starts_with(&primary_prefix)
                    || s.starts_with(&anchor_prefix)
                    || (network == NetworkProfile::LocalDevnet
                        && s.starts_with("receipts-practice-"));
                matches_net
                    && (s.ends_with(".xcr") || s.ends_with(".xcr.lock") || s.contains(".xcr.seg."))
            })?;
            return Ok(removed);
        }

        let target = self.path_for(wallet_path, network);
        if self.is_directory() {
            match fs::remove_dir_all(&target) {
                Ok(()) => removed += 1,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            return Ok(removed);
        }

        // Remove primary file.
        match fs::remove_file(&target) {
            Ok(()) => removed += 1,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        // Remove `<target>.lock` if present.
        let mut lock_os = target.as_os_str().to_owned();
        lock_os.push(".lock");
        match fs::remove_file(PathBuf::from(lock_os)) {
            Ok(()) => removed += 1,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        // Remove rolling segmented store companions (`<target>.seg.*`, `.seg.idx`, `.seg.lock`).
        if self.is_segmented() {
            let dir = target
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            if let Some(base_name) = target.file_name().and_then(|n| n.to_str()) {
                let seg_prefix = format!("{base_name}.seg.");
                removed += remove_matching_in_dir(dir, &|s| s.starts_with(&seg_prefix))?;
            }
            // Also clean app-tagged segmented deeds/cancellable journals (`deeds-<tag>-<net>.dat*`,
            // `cancellable-<tag>-<net>.dat*`).
            if matches!(self, Self::DeedsJournal | Self::CancellableJournal) {
                let net = network_file_name(network);
                let stem_prefix = if self == Self::DeedsJournal {
                    "deeds-"
                } else {
                    "cancellable-"
                };
                let net_suffix = format!("-{net}.dat");
                let practice_suffix = "-practice.dat";
                removed += remove_matching_in_dir(wallet_dir, &|s| {
                    if !s.starts_with(stem_prefix) {
                        return false;
                    }
                    let matches_suffix = |suf: &str| {
                        s.ends_with(suf)
                            || s.ends_with(&format!("{suf}.lock"))
                            || s.contains(&format!("{suf}.seg."))
                    };
                    matches_suffix(&net_suffix)
                        || (network == NetworkProfile::LocalDevnet
                            && matches_suffix(practice_suffix))
                })?;
            }
        }
        Ok(removed)
    }
}

/// Active signing identity for a wallet session, honoring any authenticated `XCRABND1`
/// `.accountbinding` rotation (including `SLH-DSA-256s` `0x07`, `HybridMlDsa87`, `SlhDsa`, and
/// Genesis `Hybrid65`).
pub struct ActiveAccount {
    /// Canonical on-chain Account address (preserved across all key rotations).
    pub address: Address,
    /// Active stateless post-quantum keypair authorized to sign for `address`.
    pub keypair: Keypair,
    /// Full canonical [`RotatedAccountBinding`] (`generation == 0` when unrotated).
    pub binding: RotatedAccountBinding,
}

impl std::fmt::Debug for ActiveAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveAccount")
            .field("address", &self.address)
            .field("scheme", &self.binding.active_scheme)
            .field("generation", &self.binding.generation)
            .finish()
    }
}

impl ActiveAccount {
    #[inline]
    pub fn public_key(&self) -> PublicKey {
        self.keypair.public_key()
    }

    #[inline]
    pub const fn scheme(&self) -> SignatureScheme {
        self.binding.active_scheme
    }

    #[inline]
    pub const fn is_rotated(&self) -> bool {
        self.binding.generation > 0
            || !matches!(
                self.binding.active_scheme,
                SignatureScheme::HybridSchnorr25519MlDsa65
            )
    }

    /// Signs a 32-byte contract/action digest with the active post-quantum account keypair.
    pub fn sign_digest(&mut self, digest: &Hash32) -> Vec<u8> {
        xcr_sdk::sign_self_contained(&mut self.keypair, digest.as_bytes())
    }

    /// Signs an arbitrary message slice with the active post-quantum account keypair.
    pub fn sign_message(&mut self, message: &[u8]) -> Vec<u8> {
        xcr_sdk::sign_self_contained(&mut self.keypair, message)
    }

    /// Signs a 1-RTT [`TransactionKind::FastTransfer`] agilely across all stateless PQ schemes
    /// (`Hybrid65`, `HybridMlDsa87`, `SlhDsa`, `SlhDsa256s`).
    pub fn sign_fast_transfer(
        &mut self,
        chain: &ChainDomain,
        kind: &TransactionKind,
    ) -> io::Result<(Hash32, Vec<u8>)> {
        xcr_sdk::sign_fast_transfer_agile(chain, &mut self.keypair, kind).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("agile FastTransfer signing failed: {e:?}"),
            )
        })
    }
}

/// On-disk wallet vault bound to an **explicit** [`NetworkProfile`] (never reading process-global
/// `cli_network()`).
#[derive(Clone, Debug)]
pub struct WalletVault {
    wallet: WalletFile,
    network: NetworkProfile,
}

impl WalletVault {
    /// Wraps `wallet` bound explicitly to `network`.
    pub fn new(wallet: WalletFile, network: NetworkProfile) -> Self {
        Self { wallet, network }
    }

    /// Convenience constructor for a plain wallet path bound to `network`.
    pub fn from_path(path: impl Into<PathBuf>, network: NetworkProfile) -> Self {
        Self {
            wallet: WalletFile::new(path),
            network,
        }
    }

    #[inline]
    pub fn wallet(&self) -> &WalletFile {
        &self.wallet
    }

    #[inline]
    pub fn path(&self) -> &Path {
        self.wallet.path()
    }

    #[inline]
    pub const fn network(&self) -> NetworkProfile {
        self.network
    }

    #[inline]
    pub fn chain_domain(&self) -> ChainDomain {
        self.network.chain_domain()
    }

    /// Resolves the scoped sidecar path for `kind` under `scope` on this vault's explicit network.
    pub fn sidecar_path(&self, scope: &SidecarScope, kind: SidecarKind) -> PathBuf {
        scope.resolve_path(self.wallet.path(), self.network, kind)
    }

    /// Opens the wallet file, derives its network-scoped seed for `self.network`, enforces
    /// `SidecarScope::Primary` vs `SidecarScope::Decoy`, and loads any authenticated `XCRABND1`
    /// `.accountbinding` strictly inside that scope.
    pub fn unlock(&self) -> io::Result<WalletSession> {
        let opened = open_wallet_file(&self.wallet)?;
        let net_seed =
            xcr_sdk::wallet_keys::network_seed_zeroizing(opened.seed.as_bytes(), self.network);
        let scope = SidecarScope::for_role(self.wallet.path(), net_seed.as_bytes(), opened.role);
        let binding_path = scope.resolve_path(
            self.wallet.path(),
            self.network,
            SidecarKind::AccountBinding,
        );
        let binding = load_account_binding_at(&binding_path);
        Ok(WalletSession {
            wallet_path: Some(self.wallet.path().to_path_buf()),
            network: self.network,
            master_seed: opened.seed,
            net_seed,
            role: opened.role,
            scope,
            binding,
            stealth_cursors: BTreeMap::new(),
            stealth_pending: BTreeSet::new(),
        })
    }

    /// Opens **untrusted / imported** wallet bytes strictly under `xcr-sdk`'s DoS-bounded KDF work
    /// ceilings (`UNTRUSTED_MAX_KDF_WORK_FACTOR`, `MAX_KEYSTORE_SLOTS`) via
    /// [`open_untrusted_wallet_bytes`] / [`open_untrusted_keystore_v6`], returning an in-memory
    /// [`WalletSession`] on `network`.
    pub fn open_untrusted_bytes(
        raw: &[u8],
        passphrase: Option<&str>,
        network: NetworkProfile,
    ) -> io::Result<WalletSession> {
        let opened = match passphrase {
            Some(pw) if xcr_sdk::is_encrypted_wallet_bytes(raw) => {
                open_untrusted_keystore_v6(raw, pw).map_err(keystore_io_err)?
            }
            other => open_untrusted_wallet_bytes(raw, other).map_err(keystore_io_err)?,
        };
        let net_seed =
            xcr_sdk::wallet_keys::network_seed_zeroizing(opened.seed.as_bytes(), network);
        let scope = if opened.role.is_decoy() {
            SidecarScope::for_role(
                Path::new("imported.wallet"),
                net_seed.as_bytes(),
                opened.role,
            )
        } else {
            SidecarScope::Primary
        };
        Ok(WalletSession {
            wallet_path: None,
            network,
            master_seed: opened.seed,
            net_seed,
            role: opened.role,
            scope,
            binding: None,
            stealth_cursors: BTreeMap::new(),
            stealth_pending: BTreeSet::new(),
        })
    }

    /// Reads an untrusted / imported wallet file from `path` (capped at owner-only limits) and
    /// opens it via [`Self::open_untrusted_bytes`], enforcing untrusted Argon2id work ceilings
    /// while binding the role-scoped `wallet_path` and loading any rotated `XCRABND1`
    /// `.accountbinding` (`RB2-M05`).
    pub fn open_untrusted_file(
        path: &Path,
        passphrase: Option<&str>,
        network: NetworkProfile,
    ) -> io::Result<WalletSession> {
        let raw = ZeroizingBytes::new(crate::duress_pin::read_wallet_file(path)?);
        let mut session = Self::open_untrusted_bytes(raw.as_slice(), passphrase, network)?;
        let scope = SidecarScope::for_role(path, session.net_seed.as_bytes(), session.role);
        let binding_path = scope.resolve_path(path, network, SidecarKind::AccountBinding);
        session.binding = load_account_binding_at(&binding_path);
        session.wallet_path = Some(path.to_path_buf());
        session.scope = scope;
        Ok(session)
    }

    /// Exhaustively removes EVERY wallet sidecar listed in [`SidecarKind::ALL`] (plus all rolling
    /// `.seg.*` / `.seg.idx` / `.seg.lock` / `.lock` / `.v*.bak` companions) for `self.network`.
    ///
    /// Returns the total number of removed sidecar files and directories.
    pub fn wipe_all_sidecars(&self) -> io::Result<usize> {
        let mut total = 0usize;
        for &kind in SidecarKind::ALL {
            total += kind.remove_at(self.wallet.path(), self.network)?;
        }
        Ok(total)
    }

    /// Restores `master_seed` into `self.wallet`, exhaustively wiping ALL stale sidecars
    /// ([`Self::wipe_all_sidecars`]) BEFORE persisting the restored wallet so no leftover
    /// `.accountbinding`, `.stealthcursor`, `.poolcache`, `.fors-leaves`, or `.rootpin` from an
    /// older wallet can poison the restored session.
    ///
    /// If `overwrite_existing` is `false` and `self.wallet` already exists, fails closed with
    /// `AlreadyExists` without touching any sidecars.
    pub fn restore_wallet(
        &self,
        master_seed: &[u8; 32],
        overwrite_existing: bool,
    ) -> io::Result<WalletSession> {
        let path = self.wallet.path();
        if !overwrite_existing && fs::symlink_metadata(path).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "{} already exists; refusing to overwrite without explicit consent",
                    path.display()
                ),
            ));
        }
        let _ = self.wipe_all_sidecars()?;
        let bytes = ZeroizingBytes::new(new_wallet_file_bytes(
            master_seed,
            self.wallet.new_file_passphrase(),
        )?);
        write_wallet_bytes(path, bytes.as_slice())?;
        self.unlock()
    }
}

/// Unlocked, memory-zeroizing wallet session carrying an explicit [`NetworkProfile`],
/// type-enforced [`SidecarScope`], authenticated rotated [`ActiveAccount`], and per-session
/// stealth cursor state (zero global mutable state).
///
/// Intentionally omits `Clone` and `Copy` so secret material and cursor mutations have one clear
/// owner and wipe cleanly on `Drop`.
pub struct WalletSession {
    wallet_path: Option<PathBuf>,
    network: NetworkProfile,
    master_seed: ZeroizingSeed,
    net_seed: ZeroizingSeed,
    role: SlotRole,
    scope: SidecarScope,
    binding: Option<RotatedAccountBinding>,
    stealth_cursors: BTreeMap<SocketAddr, u64>,
    stealth_pending: BTreeSet<u64>,
}

impl std::fmt::Debug for WalletSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletSession")
            .field("wallet_path", &self.wallet_path)
            .field("network", &self.network)
            .field("role", &self.role)
            .field("scope", &self.scope)
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

impl WalletSession {
    /// Creates an in-memory primary session from a 32-byte `master_seed` on `network`.
    pub fn from_master_seed(mut master_seed: [u8; 32], network: NetworkProfile) -> Self {
        let master = ZeroizingSeed::new(master_seed);
        xcr_secrets::wipe_bytes(&mut master_seed);
        let net_seed = xcr_sdk::wallet_keys::network_seed_zeroizing(master.as_bytes(), network);
        Self {
            wallet_path: None,
            network,
            master_seed: master,
            net_seed,
            role: SlotRole::Alone,
            scope: SidecarScope::Primary,
            binding: None,
            stealth_cursors: BTreeMap::new(),
            stealth_pending: BTreeSet::new(),
        }
    }

    /// Creates a session directly from an already-derived network seed, optional backing wallet
    /// path, and [`SlotRole`] (loading any scoped `XCRABND1` `.accountbinding` if backed by disk).
    pub fn from_network_seed(
        mut net_seed_raw: [u8; 32],
        network: NetworkProfile,
        wallet_path: Option<PathBuf>,
        role: SlotRole,
    ) -> Self {
        let net_seed = ZeroizingSeed::new(net_seed_raw);
        xcr_secrets::wipe_bytes(&mut net_seed_raw);
        let scope = match wallet_path.as_deref() {
            Some(wp) => SidecarScope::for_role(wp, net_seed.as_bytes(), role),
            None if role.is_decoy() => {
                SidecarScope::for_role(Path::new("memory.wallet"), net_seed.as_bytes(), role)
            }
            None => SidecarScope::Primary,
        };
        let binding = wallet_path.as_deref().and_then(|wp| {
            let bp = scope.resolve_path(wp, network, SidecarKind::AccountBinding);
            load_account_binding_at(&bp)
        });
        Self {
            wallet_path,
            network,
            master_seed: ZeroizingSeed::new([0u8; 32]),
            net_seed,
            role,
            scope,
            binding,
            stealth_cursors: BTreeMap::new(),
            stealth_pending: BTreeSet::new(),
        }
    }

    #[inline]
    pub const fn network(&self) -> NetworkProfile {
        self.network
    }

    #[inline]
    pub fn chain_domain(&self) -> ChainDomain {
        self.network.chain_domain()
    }

    #[inline]
    pub const fn role(&self) -> SlotRole {
        self.role
    }

    #[inline]
    pub fn is_decoy(&self) -> bool {
        self.role.is_decoy()
    }

    #[inline]
    pub fn scope(&self) -> &SidecarScope {
        &self.scope
    }

    /// Backing wallet file path if opened from disk.
    #[inline]
    pub fn wallet_path(&self) -> Option<&Path> {
        self.wallet_path.as_deref()
    }

    /// Returns the primary wallet file path ONLY when this is a non-decoy session (`None` for
    /// decoy or pure in-memory sessions).
    #[inline]
    pub fn primary_wallet_path(&self) -> Option<&Path> {
        (!self.is_decoy())
            .then_some(self.wallet_path.as_deref())
            .flatten()
    }

    #[inline]
    pub fn master_seed(&self) -> &[u8; 32] {
        self.master_seed.as_bytes()
    }

    #[inline]
    pub fn network_seed(&self) -> &[u8; 32] {
        self.net_seed.as_bytes()
    }

    /// Resolves the type-enforced sidecar path for `kind`, or `None` if this is a pure in-memory
    /// primary session with no backing disk path.
    pub fn sidecar_path(&self, kind: SidecarKind) -> Option<PathBuf> {
        let wp = self.wallet_path.as_deref()?;
        Some(self.scope.resolve_path(wp, self.network, kind))
    }

    /// Returns the active signing account (`SLH-DSA-256s` / `HybridMlDsa87` / `SlhDsa` /
    /// `Hybrid65`) + canonical genesis account [`Address`].
    ///
    /// Automatically honors any authenticated `XCRABND1` `.accountbinding` in `self.scope` (so
    /// rotated primary accounts work everywhere and `SlotRole::Decoy` NEVER reads the primary
    /// `.accountbinding`!).
    pub fn active_account(&self) -> ActiveAccount {
        if let Some(binding) = self.binding
            && let Some(keypair) =
                xcr_sdk::account_keypair_for_scheme(self.net_seed.as_bytes(), binding.active_scheme)
        {
            return ActiveAccount {
                address: binding.account_address,
                keypair,
                binding,
            };
        }
        let keypair = xcr_sdk::account_keypair(self.net_seed.as_bytes());
        let address = keypair.address();
        let binding = RotatedAccountBinding::from_key_record(address, None);
        ActiveAccount {
            address,
            keypair,
            binding,
        }
    }

    /// Canonical on-chain account [`Address`] for this session.
    pub fn account_address(&self) -> Address {
        self.active_account().address
    }

    /// Persists an authenticated `XCRABND1` rotated-account binding strictly inside `self.scope`
    /// (never overwriting the primary wallet's `.accountbinding` when in `SlotRole::Decoy`!) and
    /// updates this session's in-memory active binding.
    pub fn save_account_binding(&mut self, binding: &RotatedAccountBinding) -> io::Result<()> {
        if let Some(path) = self.sidecar_path(SidecarKind::AccountBinding) {
            save_account_binding_at(&path, binding)?;
        }
        self.binding = Some(*binding);
        Ok(())
    }

    /// Loads this session's stealth scan cursor for `node_addr`, delegating `XCRSCUR1` decoding
    /// directly to `xcr_crypto::custody_codecs::sidecars::decode_stealth_cursor` when disk-backed
    /// and falling back to per-session memory state when diskless (zero global mutable maps!).
    pub fn load_stealth_cursor(&self, node_addr: SocketAddr) -> u64 {
        let acct = self.account_address();
        if let Some(path) = self.sidecar_path(SidecarKind::StealthCursor)
            && let Ok(bytes) = read_owner_only_file(&path)
            && let Some(seq) = decode_stealth_cursor(&bytes, &acct)
        {
            return seq;
        }
        self.stealth_cursors.get(&node_addr).copied().unwrap_or(0)
    }

    /// Persists this session's stealth scan cursor via `xcr_crypto::custody_codecs::sidecars::encode_stealth_cursor`
    /// (scoped to `self.scope`) and updates per-session in-memory cursor state.
    pub fn save_stealth_cursor(&mut self, node_addr: SocketAddr, next_seq: u64) -> io::Result<()> {
        let acct = self.account_address();
        if let Some(path) = self.sidecar_path(SidecarKind::StealthCursor) {
            let encoded = encode_stealth_cursor(&acct, next_seq);
            write_owner_only_file(&path, &encoded)?;
        }
        self.stealth_cursors.insert(node_addr, next_seq);
        Ok(())
    }

    /// Loads this session's pending unclaimed stealth sequence numbers via
    /// `xcr_crypto::custody_codecs::sidecars::decode_stealth_pending_seqs` (or per-session state).
    pub fn load_stealth_pending_seqs(&self) -> Vec<u64> {
        let acct = self.account_address();
        if let Some(path) = self.sidecar_path(SidecarKind::StealthPending)
            && let Ok(bytes) = read_owner_only_file(&path)
            && let Some(seqs) = decode_stealth_pending_seqs(&bytes, &acct)
        {
            return seqs;
        }
        self.stealth_pending.iter().copied().collect()
    }

    /// Persists this session's pending unclaimed stealth sequence numbers via
    /// `xcr_crypto::custody_codecs::sidecars::encode_stealth_pending_seqs` (scoped to `self.scope`).
    pub fn save_stealth_pending_seqs(&mut self, seqs: &[u64]) -> io::Result<()> {
        let acct = self.account_address();
        self.stealth_pending = seqs.iter().copied().collect();
        if let Some(path) = self.sidecar_path(SidecarKind::StealthPending) {
            if seqs.is_empty() {
                match fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            } else {
                let encoded = encode_stealth_pending_seqs(&acct, seqs);
                write_owner_only_file(&path, &encoded)?;
            }
        }
        Ok(())
    }

    /// Queries the live elastic fee market from `node_addr` (`GetFeeMarket`, tag `237`).
    pub fn fetch_live_fee_market(&self, node_addr: SocketAddr) -> io::Result<FeeMarketSnapshot> {
        cli_get_fee_market(node_addr)
    }

    /// Computes the exact protocol-canonical weight-scaled minimum fee in bits for `req` at
    /// `base_fee_bits`, delegating 100% to `xcr_state_transition::consensus_dispatch::weight_scaled_fee`.
    pub fn required_min_fee_bits(&self, req: &NodeRpcRequest, base_fee_bits: u128) -> u128 {
        crate::helpers::weight_scaled_fee(base_fee_bits.max(MIN_BASE_FEE_BITS), req).bits()
    }

    /// Builds and signs a contract [`NodeRpcRequest`] whose fee is automatically scaled to cover
    /// its canonical wire weight at `base_fee_bits` (including ~30 KB `SLH-DSA-256s` signatures!).
    pub fn build_weighted_request<E>(
        &self,
        base_fee_bits: u128,
        build: impl FnMut(Amount) -> Result<NodeRpcRequest, E>,
    ) -> Result<(NodeRpcRequest, Amount), E> {
        let floor = base_fee_bits.max(MIN_BASE_FEE_BITS);
        crate::helpers::build_weight_fee_request(floor, Amount::from_bits(floor), build)
    }

    /// Returns a [`ShieldedPoolEngine`] bound explicitly to this session's network, spending key,
    /// and role-scoped `.poolcache` sidecar.
    pub fn pool_engine(&self) -> ShieldedPoolEngine {
        ShieldedPoolEngine::from_session(self)
    }

    /// Returns a [`StealthSyncEngine`] borrowing this session for per-session stealth scanning,
    /// claiming, and durable outbound announcement replay with zero global mutable state.
    pub fn stealth_engine(&mut self) -> StealthSyncEngine<'_> {
        StealthSyncEngine::new(self)
    }
}

/// Pure `XCRABND1` sidecar encoder/writer delegating 100% to `xcr_crypto::custody_codecs::sidecars`.
pub(crate) fn save_account_binding_at(
    path: &Path,
    binding: &RotatedAccountBinding,
) -> io::Result<()> {
    let rec = AccountBindingRecord {
        account_address: binding.account_address,
        active_scheme: binding.active_scheme,
        generation: binding.generation,
    };
    let buf = encode_account_binding(&rec).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "unsupported non-agile account binding scheme {:?}",
                binding.active_scheme
            ),
        )
    })?;
    write_owner_only_file(path, &buf)
}

/// Pure `XCRABND1` sidecar reader/decoder delegating 100% to `xcr_crypto::custody_codecs::sidecars`.
pub(crate) fn load_account_binding_at(path: &Path) -> Option<RotatedAccountBinding> {
    let raw = read_owner_only_file(path).ok()?;
    let rec = decode_account_binding(&raw)?;
    Some(RotatedAccountBinding {
        account_address: rec.account_address,
        active_scheme: rec.active_scheme,
        generation: rec.generation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_secrets::ZeroizingPassphrase;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xcr_vault_session_{name}_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn vault_session_explicit_network_isolated_decoy_and_rotated_account_binding() {
        let dir = scratch("decoy-and-binding");
        let path = dir.join("owner.wallet");
        let real_seed = xcr_sdk::new_master_seed();
        let real_wf = WalletFile::with_passphrase(
            &path,
            ZeroizingPassphrase::new("real-passphrase-2027".to_owned()),
        );
        crate::save_wallet_seed(&real_wf, &real_seed).unwrap();
        let _decoy_seed =
            crate::duress_pin::set_duress_pin(&path, "real-passphrase-2027", "87654321", None)
                .unwrap();

        let mainnet_vault = WalletVault::new(real_wf.clone(), NetworkProfile::Mainnet);
        let testnet_vault = WalletVault::new(real_wf.clone(), NetworkProfile::TestnetBeta);

        // Explicit NetworkProfile derives distinct keys without touching global cli_network()!
        let mut s_main = mainnet_vault.unlock().unwrap();
        let s_test = testnet_vault.unlock().unwrap();
        assert_ne!(s_main.network_seed(), s_test.network_seed());
        assert_eq!(s_main.network(), NetworkProfile::Mainnet);
        assert_eq!(s_test.network(), NetworkProfile::TestnetBeta);
        assert_eq!(s_main.role(), SlotRole::Guarded);
        assert!(s_main.scope().is_primary());

        // Persist a rotated `SLH-DSA-256s` binding on Mainnet primary session.
        let genesis_addr = s_main.account_address();
        let rotated = RotatedAccountBinding {
            account_address: genesis_addr,
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: 2,
        };
        s_main.save_account_binding(&rotated).unwrap();
        let reopened_main = mainnet_vault.unlock().unwrap();
        let active = reopened_main.active_account();
        assert_eq!(active.address, genesis_addr);
        assert_eq!(active.scheme(), SignatureScheme::SlhDsa256s);
        assert!(active.is_rotated());

        // Decoy session on the EXACT SAME file MUST NEVER read or overwrite primary sidecars!
        let decoy_wf =
            WalletFile::with_passphrase(&path, ZeroizingPassphrase::new("87654321".to_owned()));
        let decoy_vault = WalletVault::new(decoy_wf, NetworkProfile::Mainnet);
        let mut s_decoy = decoy_vault.unlock().unwrap();
        assert!(s_decoy.is_decoy());
        assert!(s_decoy.scope().is_decoy());
        assert!(s_decoy.primary_wallet_path().is_none());
        let decoy_active = s_decoy.active_account();
        assert_ne!(decoy_active.address, genesis_addr);
        assert_eq!(
            decoy_active.scheme(),
            SignatureScheme::HybridSchnorr25519MlDsa65
        );

        // Saving binding & cursor in decoy session NEVER modifies primary `.accountbinding` or `.stealthcursor`.
        let fake_binding = RotatedAccountBinding {
            account_address: decoy_active.address,
            active_scheme: SignatureScheme::HybridMlDsa87,
            generation: 9,
        };
        s_decoy.save_account_binding(&fake_binding).unwrap();
        let node: SocketAddr = "127.0.0.1:9400".parse().unwrap();
        s_main.save_stealth_cursor(node, 42).unwrap();
        s_decoy.save_stealth_cursor(node, 999).unwrap();

        let verified_main = mainnet_vault.unlock().unwrap();
        assert_eq!(verified_main.active_account().address, genesis_addr);
        assert_eq!(
            verified_main.active_account().scheme(),
            SignatureScheme::SlhDsa256s
        );
        assert_eq!(verified_main.load_stealth_cursor(node), 42);
        for &kind in SidecarKind::ALL {
            assert_ne!(
                mainnet_vault.sidecar_path(&SidecarScope::Primary, kind),
                s_decoy.sidecar_path(kind).unwrap(),
                "decoy sidecar {kind:?} collided with primary!"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wipe_all_sidecars_and_restore_wallet_clean_every_sidecar_exhaustively() {
        let dir = scratch("wipe-restore");
        let path = dir.join("vault.wallet");
        let seed_a = xcr_sdk::new_master_seed();
        let seed_b = xcr_sdk::new_master_seed();
        let wf = WalletFile::new(&path);
        crate::save_wallet_seed(&wf, &seed_a).unwrap();

        let vault = WalletVault::new(wf, NetworkProfile::Mainnet);
        let mut session = vault.unlock().unwrap();
        let addr_a = session.account_address();
        session
            .save_account_binding(&RotatedAccountBinding {
                account_address: addr_a,
                active_scheme: SignatureScheme::SlhDsa256s,
                generation: 3,
            })
            .unwrap();
        session
            .save_stealth_cursor("127.0.0.1:9400".parse().unwrap(), 77)
            .unwrap();
        session.save_stealth_pending_seqs(&[5, 11]).unwrap();
        // Create extra sidecars including directory & segmented files.
        let fors_dir = vault.sidecar_path(&SidecarScope::Primary, SidecarKind::ForsLeaves);
        fs::create_dir_all(&fors_dir).unwrap();
        write_owner_only_file(
            &fors_dir.join("fors-test.leaf"),
            b"XCR_FORS_USED_SIGS_V1 1\n",
        )
        .unwrap();
        let hist_base = vault.sidecar_path(&SidecarScope::Primary, SidecarKind::History);
        let hist_seg = PathBuf::from(format!("{}.seg.000000", hist_base.display()));
        write_owner_only_file(&hist_seg, b"dummy-seg").unwrap();
        let bak_path = PathBuf::from(format!("{}.v3.bak", path.display()));
        write_owner_only_file(&bak_path, b"old-bak").unwrap();

        // `RB2-M01`: Verify `RootPin` resolves `<wallet>.rootpin` across ALL networks, and
        // `SosKit` uses explicit `network` + `.sos` extension (never process-global `cli_network()`).
        let expected_rootpin = PathBuf::from(format!("{}.rootpin", path.display()));
        assert_eq!(
            SidecarKind::RootPin.path_for(&path, NetworkProfile::Mainnet),
            expected_rootpin
        );
        assert_eq!(
            SidecarKind::RootPin.path_for(&path, NetworkProfile::TestnetBeta),
            expected_rootpin
        );
        assert_eq!(
            SidecarKind::RootPin.path_for(&path, NetworkProfile::LocalDevnet),
            expected_rootpin
        );
        assert_eq!(
            SidecarKind::SosKit.path_for(&path, NetworkProfile::Mainnet),
            path.with_extension("sos")
        );
        assert_eq!(
            SidecarKind::SosKit.path_for(&path, NetworkProfile::TestnetBeta),
            path.with_extension("testnet.sos")
        );
        assert_eq!(
            SidecarKind::SosKit.path_for(&path, NetworkProfile::LocalDevnet),
            path.with_extension("devnet.sos")
        );

        // Create ALL 6 newly added sidecars + segmented `.seg.000000`/`.seg.idx` companions for
        // `DeedsJournal`, `CancellableJournal`, `CashLinks`, and `Receipts`, plus `RootPin` & `SosKit`!
        let rootpin_path = vault.sidecar_path(&SidecarScope::Primary, SidecarKind::RootPin);
        let sos_path = vault.sidecar_path(&SidecarScope::Primary, SidecarKind::SosKit);
        let freeslots_path = vault.sidecar_path(&SidecarScope::Primary, SidecarKind::FreeSlots);
        let paired_grant_path =
            vault.sidecar_path(&SidecarScope::Primary, SidecarKind::PairedGrant);
        let sosguard_path = vault.sidecar_path(&SidecarScope::Primary, SidecarKind::SosGuard);
        let cashlinks_base = vault.sidecar_path(&SidecarScope::Primary, SidecarKind::CashLinks);
        let cashlinks_seg = PathBuf::from(format!("{}.seg.000000", cashlinks_base.display()));
        let cashlinks_idx = PathBuf::from(format!("{}.seg.idx", cashlinks_base.display()));
        let deeds_base = vault.sidecar_path(&SidecarScope::Primary, SidecarKind::DeedsJournal);
        let deeds_seg = PathBuf::from(format!("{}.seg.000000", deeds_base.display()));
        let deeds_idx = PathBuf::from(format!("{}.seg.idx", deeds_base.display()));
        let canc_base = vault.sidecar_path(&SidecarScope::Primary, SidecarKind::CancellableJournal);
        let canc_seg = PathBuf::from(format!("{}.seg.000000", canc_base.display()));
        let canc_idx = PathBuf::from(format!("{}.seg.idx", canc_base.display()));
        let travel_tagged = dir.join(format!("travel-rule-{}.xcr", addr_a.short_hex()));
        let receipts_tagged = dir.join(format!("receipts-mainnet-{}.xcr", addr_a.short_hex()));
        let receipts_seg = PathBuf::from(format!("{}.seg.000000", receipts_tagged.display()));
        let receipts_idx = PathBuf::from(format!("{}.seg.idx", receipts_tagged.display()));
        let extra_files = [
            &rootpin_path,
            &sos_path,
            &freeslots_path,
            &paired_grant_path,
            &sosguard_path,
            &cashlinks_base,
            &cashlinks_seg,
            &cashlinks_idx,
            &deeds_base,
            &deeds_seg,
            &deeds_idx,
            &canc_base,
            &canc_seg,
            &canc_idx,
            &travel_tagged,
            &receipts_tagged,
            &receipts_seg,
            &receipts_idx,
        ];
        for f in extra_files {
            write_owner_only_file(f, b"rb2-m01-sidecar").unwrap();
            assert!(f.exists(), "expected fixture file {}", f.display());
        }

        // Refuses overwrite when `overwrite_existing == false`.
        assert_eq!(
            vault.restore_wallet(&seed_b, false).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );

        // Restore with `overwrite_existing == true` wipes EVERY sidecar cleanly!
        let restored = vault.restore_wallet(&seed_b, true).unwrap();
        assert_eq!(restored.master_seed(), &seed_b);
        assert_ne!(restored.account_address(), addr_a);
        assert!(!restored.active_account().is_rotated());
        assert_eq!(
            restored.load_stealth_cursor("127.0.0.1:9400".parse().unwrap()),
            0
        );
        assert!(restored.load_stealth_pending_seqs().is_empty());
        assert!(!fors_dir.exists());
        assert!(!hist_seg.exists());
        assert!(!bak_path.exists());
        for f in extra_files {
            assert!(
                !f.exists(),
                "RB2-M01: wipe_all_sidecars left behind {}",
                f.display()
            );
        }

        // Untrusted wallet bytes open cleanly under untrusted KDF caps.
        let sealed = xcr_sdk::seal_paired_wallet(&seed_b, "untrusted-pass-123").unwrap();
        let opened = WalletVault::open_untrusted_bytes(
            &sealed,
            Some("untrusted-pass-123"),
            NetworkProfile::Mainnet,
        )
        .unwrap();
        assert_eq!(opened.master_seed(), &seed_b);

        let _ = fs::remove_dir_all(&dir);
    }
}
