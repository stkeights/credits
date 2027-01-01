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
use xcr_p2p::{
    ContractWaitPolicy, FnRpcObserver, NodeRpcRequest, NodeRpcResponse, RpcEvent, RpcTransport,
};
use xcr_primitives::{
    Address, Amount, ChainDomain, EpochId, Hash32, MIN_BASE_FEE_BITS, Transaction, TransactionKind,
};
use xcr_sdk::{
    RotatedAccountBinding, SlotRole, open_untrusted_keystore_v6, open_untrusted_wallet_bytes,
};
use xcr_secrets::owner_only::{read_owner_only_file, write_owner_only_file};
use xcr_secrets::{ZeroizingBytes, ZeroizingSeed};

use crate::duress_pin::keystore_io_err;
use crate::node_rpc::{DEFAULT_RPC_TIMEOUT, FeeMarketSnapshot, cli_get_fee_market};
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
    /// User-configurable daily spending limit (`<wallet>.dailylimit`).
    DailyLimit,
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
    /// Cached local wallet balance snapshot (`<wallet>.balance`).
    Balance,
    /// Encrypted offline payments & allowances book (`offline-<tag>-<network>.dat` / `.seg.*`).
    OfflineBook,
    /// Local P2P 2-of-3 fiat escrow ledger (`p2p_fiat_escrows.txt`).
    FiatEscrowBook,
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
        Self::DailyLimit,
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
        Self::Balance,
        Self::OfflineBook,
        Self::FiatEscrowBook,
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
            Self::DailyLimit => "dailylimit",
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
            Self::Balance => "balance",
            Self::OfflineBook => "offline",
            Self::FiatEscrowBook => "p2p_fiat_escrows.txt",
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
                | Self::OfflineBook
                | Self::CashLinks
                | Self::Receipts
        )
    }

    /// Returns `true` if this sidecar is a directory-shared (un-namespaced or tag-keyed) resource
    /// in `wallet_dir` rather than strictly scoped to `<wallet>`'s filename stem (`RB2-H3`).
    pub const fn is_directory_shared(self) -> bool {
        matches!(
            self,
            Self::OfflineBook
                | Self::FiatEscrowBook
                | Self::TravelRule
                | Self::Receipts
                | Self::GuardianDir
                | Self::VaultLedger
                | Self::SwapSecrets
                | Self::PeerBook
        )
    }

    /// Resolves the canonical path for this sidecar beside `wallet_path` on `network`.
    pub fn path_for(self, wallet_path: &Path, network: NetworkProfile) -> PathBuf {
        let dir = wallet_path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        match self {
            // `HI-32`: Matches `private_default::pool_target_path` (`<wallet>.pooltarget`
            // appended directly to `wallet_path`, e.g., `credit.wallet.pooltarget`).
            Self::PoolTarget => crate::private_default::pool_target_path(wallet_path),
            Self::DailyLimit => crate::daily_limit::daily_limit_path(wallet_path),
            // `RB2-M01`: Matches `node_rpc::root_pin_path` (`<wallet>.rootpin` across ALL networks).
            Self::RootPin => {
                let mut name = wallet_path.as_os_str().to_owned();
                name.push(".rootpin");
                PathBuf::from(name)
            }
            // `RB2-M01`: Explicit `network` (never process-global `cli_network()`) and `.sos`.
            Self::SosKit => sidecar_path_for_network(wallet_path, network, "sos"),
            Self::OfflineBook => dir.join(format!("offline-{}.dat", network_file_name(network))),
            Self::FiatEscrowBook => dir.join("p2p_fiat_escrows.txt"),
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
    ///
    /// When sibling `*.wallet` files exist in `wallet_dir` (`RB2-H3`), NEVER wildcard-deletes
    /// directory-shared files (`offline-*-*.dat`, `travel-rule-*.xcr`, `receipts-*.xcr`,
    /// `deeds-*.dat`, `cancellable-*.dat`, `swap-secrets.xcr`, `p2p_fiat_escrows.txt`,
    /// `vault-ledger.xcr`, `peers-*.txt`, or `guardian/`). Use
    /// [`Self::remove_at_with_owner_tag`] to also remove address-tagged files belonging strictly
    /// to this wallet's `<short_hex>` in a shared directory.
    pub fn remove_at(self, wallet_path: &Path, network: NetworkProfile) -> io::Result<usize> {
        self.remove_at_with_owner_tag(wallet_path, network, None)
    }

    /// Like [`Self::remove_at`], additionally removing address-tagged directory files
    /// (`offline-<tag>-<net>.dat*`, `travel-rule-<tag>.xcr*`, `receipts-<net>-<tag>.xcr*`,
    /// `deeds-<tag>-<net>.dat*`, `cancellable-<tag>-<net>.dat*`) matching `owner_short_hex` even
    /// when sibling `*.wallet` files share `wallet_dir` (`RB2-H3`).
    pub fn remove_at_with_owner_tag(
        self,
        wallet_path: &Path,
        network: NetworkProfile,
        owner_short_hex: Option<&str>,
    ) -> io::Result<usize> {
        let mut removed = 0usize;
        let wallet_dir = wallet_path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let siblings = has_sibling_wallets(wallet_path);
        let owner_tag = owner_short_hex
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_ascii_lowercase);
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
        let remove_file_and_lock_and_segs = |base: &Path| -> io::Result<usize> {
            let mut count = 0usize;
            match fs::remove_file(base) {
                Ok(()) => count += 1,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            let mut lock_os = base.as_os_str().to_owned();
            lock_os.push(".lock");
            match fs::remove_file(PathBuf::from(lock_os)) {
                Ok(()) => count += 1,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            let dir = base
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            if let Some(base_name) = base.file_name().and_then(|n| n.to_str()) {
                let seg_prefix = format!("{base_name}.seg.");
                count += remove_matching_in_dir(dir, &|s| s.starts_with(&seg_prefix))?;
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
            if siblings {
                if let Some(ref tag) = owner_tag {
                    let exact = format!("travel-rule-{tag}.xcr");
                    let exact_lock = format!("{exact}.lock");
                    removed += remove_matching_in_dir(wallet_dir, &|s| {
                        s.eq_ignore_ascii_case(&exact) || s.eq_ignore_ascii_case(&exact_lock)
                    })?;
                }
                return Ok(removed);
            }
            removed += remove_matching_in_dir(wallet_dir, &|s| {
                (s.starts_with("travel-rule-") || s.starts_with("travel-rule.xcr"))
                    && (s.ends_with(".xcr") || s.ends_with(".xcr.lock"))
            })?;
            return Ok(removed);
        }

        if self == Self::Receipts {
            let net = network_file_name(network);
            if siblings {
                if let Some(ref tag) = owner_tag {
                    let prefix = format!("receipts-{net}-{tag}.xcr");
                    let practice_prefix = format!("receipts-practice-{tag}.xcr");
                    removed += remove_matching_in_dir(wallet_dir, &|s| {
                        let lower = s.to_ascii_lowercase();
                        let matches_base = |base: &str| {
                            lower == base
                                || lower == format!("{base}.lock")
                                || lower.starts_with(&format!("{base}.seg."))
                        };
                        matches_base(&prefix)
                            || (network == NetworkProfile::LocalDevnet
                                && matches_base(&practice_prefix))
                    })?;
                }
                return Ok(removed);
            }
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

        if self == Self::OfflineBook {
            let net = network_file_name(network);
            if siblings {
                if let Some(ref tag) = owner_tag {
                    let base = format!("offline-{tag}-{net}.dat");
                    let practice_base = format!("offline-{tag}-practice.dat");
                    removed += remove_matching_in_dir(wallet_dir, &|s| {
                        let lower = s.to_ascii_lowercase();
                        let matches_base = |b: &str| {
                            lower == b
                                || lower == format!("{b}.lock")
                                || lower.starts_with(&format!("{b}.seg."))
                        };
                        matches_base(&base)
                            || (network == NetworkProfile::LocalDevnet
                                && matches_base(&practice_base))
                    })?;
                }
                return Ok(removed);
            }
            let net_suffix = format!("-{net}.dat");
            let practice_suffix = "-practice.dat";
            removed += remove_matching_in_dir(wallet_dir, &|s| {
                if !s.starts_with("offline-") {
                    return false;
                }
                let matches_suffix = |suf: &str| {
                    s.ends_with(suf)
                        || s.ends_with(&format!("{suf}.lock"))
                        || s.contains(&format!("{suf}.seg."))
                };
                matches_suffix(&net_suffix)
                    || (network == NetworkProfile::LocalDevnet && matches_suffix(practice_suffix))
            })?;
            return Ok(removed);
        }

        // Un-namespaced directory-shared files (`p2p_fiat_escrows.txt`, `swap-secrets.xcr`,
        // `vault-ledger.xcr`, `peers-*.txt`, `guardian/`) MUST NOT be deleted when sibling
        // `*.wallet` files share `wallet_dir` (`RB2-H3`).
        if siblings && self.is_directory_shared() {
            return Ok(0);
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

        // `HI-32` / `RB2-H3`: Clean stem-appended companions alongside `with_extension` paths:
        // - `PoolTarget`: legacy `with_extension("pooltarget")` alongside canonical `<wallet>.pooltarget`
        // - `Balance`: appended `<wallet>.balance` alongside `.balance`
        // - `HandlePins`: canonical `<wallet>.handlepins*` AND legacy `<wallet>.decoy.handlepins*`
        // - `PendingHandle`: canonical `<wallet>.pending_handle`
        if self == Self::PoolTarget {
            let legacy = sidecar_path_for_network(wallet_path, network, "pooltarget");
            if legacy != target {
                match fs::remove_file(&legacy) {
                    Ok(()) => removed += 1,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
                let mut legacy_lock = legacy.as_os_str().to_owned();
                legacy_lock.push(".lock");
                match fs::remove_file(PathBuf::from(legacy_lock)) {
                    Ok(()) => removed += 1,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
        } else if self == Self::Balance {
            let mut appended_os = wallet_path.as_os_str().to_owned();
            appended_os.push(".balance");
            let appended = PathBuf::from(appended_os);
            if appended != target {
                match fs::remove_file(&appended) {
                    Ok(()) => removed += 1,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
                let mut appended_lock = appended.as_os_str().to_owned();
                appended_lock.push(".lock");
                match fs::remove_file(PathBuf::from(appended_lock)) {
                    Ok(()) => removed += 1,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
        } else if self == Self::HandlePins {
            let canonical_pins = crate::handles::handle_pins_path(wallet_path);
            if canonical_pins != target {
                removed += remove_file_and_lock_and_segs(&canonical_pins)?;
            }
            let mut legacy_decoy_pins = wallet_path.as_os_str().to_owned();
            legacy_decoy_pins.push(".decoy.handlepins");
            removed += remove_file_and_lock_and_segs(&PathBuf::from(legacy_decoy_pins))?;
        } else if self == Self::PendingHandle {
            let canonical_pending = crate::handle_onboarding::pending_handle_path(wallet_path);
            if canonical_pending != target {
                removed += remove_file_and_lock_and_segs(&canonical_pending)?;
            }
        } else if self == Self::AccountBinding {
            let mut appended_os = wallet_path.as_os_str().to_owned();
            appended_os.push(".accountbinding");
            let appended = PathBuf::from(appended_os);
            if appended != target {
                removed += remove_file_and_lock_and_segs(&appended)?;
            }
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
            // `cancellable-<tag>-<net>.dat*`), strictly scoped to `owner_tag` when sibling wallets
            // exist (`RB2-H3`).
            if matches!(self, Self::DeedsJournal | Self::CancellableJournal) {
                let net = network_file_name(network);
                let stem_prefix = if self == Self::DeedsJournal {
                    "deeds-"
                } else {
                    "cancellable-"
                };
                if siblings {
                    if let Some(ref tag) = owner_tag {
                        let base = format!("{stem_prefix}{tag}-{net}.dat");
                        let practice_base = format!("{stem_prefix}{tag}-practice.dat");
                        removed += remove_matching_in_dir(wallet_dir, &|s| {
                            let lower = s.to_ascii_lowercase();
                            let matches_base = |b: &str| {
                                lower == b
                                    || lower == format!("{b}.lock")
                                    || lower.starts_with(&format!("{b}.seg."))
                            };
                            matches_base(&base)
                                || (network == NetworkProfile::LocalDevnet
                                    && matches_base(&practice_base))
                        })?;
                    }
                } else {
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
        }
        Ok(removed)
    }
}

/// Returns `true` if `wallet_path`'s parent directory contains any OTHER `*.wallet` file besides
/// `wallet_path` itself (`RB2-H3`), preventing directory-shared un-namespaced sidecars from being
/// wildcard-deleted across sibling wallets.
pub(crate) fn has_sibling_wallets(wallet_path: &Path) -> bool {
    let dir = wallet_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let self_name = wallet_path.file_name().and_then(|n| n.to_str());
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        let is_wallet = Path::new(name)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("wallet"));
        if !is_wallet {
            continue;
        }
        let is_self = self_name.is_some_and(|me| {
            #[cfg(windows)]
            {
                name.eq_ignore_ascii_case(me)
            }
            #[cfg(not(windows))]
            {
                name == me
            }
        });
        if !is_self {
            return true;
        }
    }
    false
}

/// Distinct typed wrapper around a wallet's **Genesis ownership keypair**
/// (`HybridSchnorr25519MlDsa65`, derived from `xcr_sdk::account_keypair(net_seed)`).
///
/// Separate from [`ActiveAccount`] by construction (`DM-B1`) so callers NEVER accidentally confuse
/// genesis ownership identity (e.g. initial account address derivation, recovery checks, or
/// pre-rotation proofs) with the wallet's currently active rotated signing keypair (such as
/// `SLH-DSA-256s` `0x07` or `HybridMlDsa87` bound in `.accountbinding`).
pub struct GenesisOwnerKeypair(pub Keypair);

impl std::fmt::Debug for GenesisOwnerKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GenesisOwnerKeypair")
            .field("address", &self.0.address())
            .field("scheme", &self.0.public_key().scheme)
            .finish()
    }
}

impl GenesisOwnerKeypair {
    /// Derives the unrotated Genesis `HybridSchnorr25519MlDsa65` ownership keypair from a
    /// network-scoped 32-byte `net_seed`.
    pub fn derive_from_network_seed(net_seed: &[u8; 32]) -> Self {
        Self(xcr_sdk::account_keypair(net_seed))
    }

    /// Wraps an explicit genesis ownership [`Keypair`].
    pub fn from_keypair(keypair: Keypair) -> Self {
        Self(keypair)
    }

    #[inline]
    pub fn address(&self) -> Address {
        self.0.address()
    }

    #[inline]
    pub fn public_key(&self) -> PublicKey {
        self.0.public_key()
    }

    #[inline]
    pub fn as_keypair(&self) -> &Keypair {
        &self.0
    }

    #[inline]
    pub fn as_keypair_mut(&mut self) -> &mut Keypair {
        &mut self.0
    }

    #[inline]
    pub fn into_keypair(self) -> Keypair {
        self.0
    }

    /// Signs `message` with the genesis ownership keypair as a self-contained agile envelope.
    pub fn sign_self_contained(&mut self, message: &[u8]) -> Vec<u8> {
        xcr_sdk::sign_self_contained(&mut self.0, message)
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

    /// Builds and signs a complete 1-RTT fast-path [`Transaction`] agilely across all stateless
    /// PQ schemes (`Hybrid65`, `HybridMlDsa87`, `SlhDsa`, `SlhDsa256s`), attaching the signed
    /// `XCRE` `expires_epoch` to a `FastTransfer` (`Z-10`).
    pub fn sign_fast_transaction(
        &mut self,
        chain: &ChainDomain,
        kind: TransactionKind,
        expires_epoch: Option<EpochId>,
    ) -> io::Result<Transaction> {
        xcr_sdk::sign_fast_transaction_agile(chain, &mut self.keypair, kind, expires_epoch).map_err(
            |e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("agile FastTransfer signing failed: {e:?}"),
                )
            },
        )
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
        if !opened.role.is_decoy() {
            crate::key_change::register_active_account_wallet_for_network(
                net_seed.as_bytes(),
                self.wallet.path().to_path_buf(),
                self.network,
            );
        }
        crate::silent_sos::arm(
            &SidecarKind::SosKit.path_for(self.wallet.path(), self.network),
            net_seed.as_bytes(),
        );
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
        if !session.role.is_decoy() {
            crate::key_change::register_active_account_wallet_for_network(
                session.net_seed.as_bytes(),
                path.to_path_buf(),
                network,
            );
        }
        let binding_path = scope.resolve_path(path, network, SidecarKind::AccountBinding);
        session.binding = load_account_binding_at(&binding_path);
        session.wallet_path = Some(path.to_path_buf());
        session.scope = scope;
        Ok(session)
    }

    /// Exhaustively removes EVERY wallet sidecar listed in [`SidecarKind::ALL`] (plus all rolling
    /// `.seg.*` / `.seg.idx` / `.seg.lock` / `.lock` / `.v*.bak` companions) for `self.network`.
    /// When sibling `*.wallet` files share the directory (`RB2-H3`), preserves directory-shared
    /// files while wiping all per-wallet stem-scoped sidecars (plus address-tagged files matching
    /// `owner_short_hex` when provided via [`Self::wipe_all_sidecars_for_owner`]).
    ///
    /// Returns the total number of removed sidecar files and directories.
    pub fn wipe_all_sidecars(&self) -> io::Result<usize> {
        let mut total = 0usize;
        for &kind in SidecarKind::ALL {
            total += kind.remove_at(self.wallet.path(), self.network)?;
        }
        Ok(total)
    }

    /// Like [`Self::wipe_all_sidecars`], also removing address-tagged files
    /// (`offline-<owner_short_hex>-*.dat*`, `deeds-<owner_short_hex>-*.dat*`,
    /// `cancellable-<owner_short_hex>-*.dat*`, `travel-rule-<owner_short_hex>.xcr*`,
    /// `receipts-*-<owner_short_hex>.xcr*`) belonging strictly to `owner_short_hex` even in a
    /// shared multi-wallet directory (`RB2-H3`).
    pub fn wipe_all_sidecars_for_owner(&self, owner_short_hex: &str) -> io::Result<usize> {
        let mut total = 0usize;
        for &kind in SidecarKind::ALL {
            total += kind.remove_at_with_owner_tag(
                self.wallet.path(),
                self.network,
                Some(owner_short_hex),
            )?;
        }
        Ok(total)
    }

    /// Exhaustively removes EVERY wallet sidecar listed in [`SidecarKind::ALL`] across ALL
    /// [`NetworkProfile`]s (`Mainnet`, `TestnetBeta`, `LocalDevnet`) beside `wallet_path` (`HI-32`).
    ///
    /// Must be invoked BEFORE saving a recovered or newly paired master seed into `wallet_path` so
    /// no stale `.accountbinding`, `.pooltarget`, `.stealthcursor`, `.paired_grant`, `.balance`,
    /// `offline-*.dat`, or `p2p_fiat_escrows.txt` from a previous wallet can poison the restored
    /// session.
    pub fn wipe_all_sidecars_at(wallet_path: &Path) -> io::Result<usize> {
        let mut total = 0usize;
        for network in [
            NetworkProfile::Mainnet,
            NetworkProfile::TestnetBeta,
            NetworkProfile::LocalDevnet,
        ] {
            total += Self::from_path(wallet_path, network).wipe_all_sidecars()?;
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

    /// Returns the distinct unrotated [`GenesisOwnerKeypair`] for this session's network seed
    /// (`DM-B1`), separate from [`Self::active_account`] which honors rotated `.accountbinding`.
    pub fn genesis_owner_keypair(&self) -> GenesisOwnerKeypair {
        GenesisOwnerKeypair::derive_from_network_seed(self.net_seed.as_bytes())
    }

    /// Converts this session into a cohesive [`WalletContext`] paired with `transport` (`DM-B1`).
    pub fn to_context(&self, transport: RpcTransport) -> WalletContext {
        WalletContext::from_session(self, transport)
    }

    /// Consumes this session into a cohesive [`WalletContext`] paired with `transport` (`DM-B1`).
    pub fn into_context(self, transport: RpcTransport) -> WalletContext {
        WalletContext::from_session(&self, transport)
    }

    /// Returns a [`StealthSyncEngine`] borrowing this session for per-session stealth scanning,
    /// claiming, and durable outbound announcement replay with zero global mutable state.
    pub fn stealth_engine(&mut self) -> StealthSyncEngine<'_> {
        StealthSyncEngine::new(self)
    }
}

/// Cohesive Deep Module (`DM-B1`) bundling an explicit [`NetworkProfile`], authenticated rotated
/// [`ActiveAccount`], [`SlotRole`], type-enforced [`SidecarScope`], and persistent
/// [`RpcTransport`].
///
/// Enables `xcr-cli`, `xcr-console`, and internal `xcr-wallet` engines to execute network, custody,
/// signing, and sidecar operations cleanly WITHOUT mutating process-global `CLI_NETWORK` or mixing
/// primary and duress decoy sidecars.
pub struct WalletContext {
    /// Explicit target network (`Mainnet`, `TestnetBeta`, `LocalDevnet`) — never process-global.
    pub network: NetworkProfile,
    /// Active signing identity honoring any scoped `XCRABND1` `.accountbinding` rotation.
    pub active_account: ActiveAccount,
    /// Opened keystore slot role (`Alone`, `Guarded`, or `Decoy`).
    pub role: SlotRole,
    /// Type-enforced sidecar isolation scope (`Primary` vs isolated `Decoy` scratch dir).
    pub sidecars: SidecarScope,
    /// Persistent multi-endpoint UDP RPC transport with configurable wait policy & failover.
    pub transport: RpcTransport,
    wallet_path: Option<PathBuf>,
    net_seed: ZeroizingSeed,
}

impl std::fmt::Debug for WalletContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletContext")
            .field("network", &self.network)
            .field("active_account", &self.active_account)
            .field("role", &self.role)
            .field("sidecars", &self.sidecars)
            .field("wallet_path", &self.wallet_path)
            .field("endpoints", &self.transport.endpoints())
            .finish_non_exhaustive()
    }
}

impl WalletContext {
    /// Constructs a [`WalletContext`] from an already-unlocked [`WalletSession`] and `transport`.
    pub fn from_session(session: &WalletSession, transport: RpcTransport) -> Self {
        Self {
            network: session.network(),
            active_account: session.active_account(),
            role: session.role(),
            sidecars: session.scope().clone(),
            transport,
            wallet_path: session.wallet_path().map(Path::to_path_buf),
            net_seed: ZeroizingSeed::new(*session.network_seed()),
        }
    }

    /// Convenience constructor binding `session` to a single RPC `node_addr` with standard
    /// [`ContractWaitPolicy::full_confirm`] patience.
    pub fn from_session_endpoint(session: &WalletSession, node_addr: SocketAddr) -> Self {
        Self::from_session(
            session,
            RpcTransport::single(
                node_addr,
                ContractWaitPolicy::full_confirm(DEFAULT_RPC_TIMEOUT),
            ),
        )
    }

    /// Unlocks `wallet` on explicit `network` (zero reliance on `CLI_NETWORK`), enforces
    /// [`SidecarScope::for_role`], loads any scoped rotated `.accountbinding`, and attaches
    /// `transport`.
    pub fn unlock(
        wallet: &WalletFile,
        network: NetworkProfile,
        transport: RpcTransport,
    ) -> io::Result<Self> {
        let session = WalletVault::new(wallet.clone(), network).unlock()?;
        Ok(Self::from_session(&session, transport))
    }

    /// Convenience wrapper around [`Self::unlock`] for a single RPC `node_addr`.
    pub fn unlock_endpoint(
        wallet: &WalletFile,
        network: NetworkProfile,
        node_addr: SocketAddr,
    ) -> io::Result<Self> {
        Self::unlock(
            wallet,
            network,
            RpcTransport::single(
                node_addr,
                ContractWaitPolicy::full_confirm(DEFAULT_RPC_TIMEOUT),
            ),
        )
    }

    /// Constructs an in-memory primary [`WalletContext`] from a 32-byte `master_seed` on explicit
    /// `network` and `transport`.
    pub fn from_master_seed(
        master_seed: [u8; 32],
        network: NetworkProfile,
        transport: RpcTransport,
    ) -> Self {
        let session = WalletSession::from_master_seed(master_seed, network);
        Self::from_session(&session, transport)
    }

    /// Constructs a [`WalletContext`] directly from a network-scoped seed, explicit `network`,
    /// optional backing `wallet_path`, [`SlotRole`], and `transport`.
    pub fn from_network_seed(
        net_seed: [u8; 32],
        network: NetworkProfile,
        wallet_path: Option<PathBuf>,
        role: SlotRole,
        transport: RpcTransport,
    ) -> Self {
        let session = WalletSession::from_network_seed(net_seed, network, wallet_path, role);
        Self::from_session(&session, transport)
    }

    #[inline]
    pub fn chain_domain(&self) -> ChainDomain {
        self.network.chain_domain()
    }

    #[inline]
    pub fn is_decoy(&self) -> bool {
        self.role.is_decoy()
    }

    #[inline]
    pub fn wallet_path(&self) -> Option<&Path> {
        self.wallet_path.as_deref()
    }

    /// Returns the backing wallet path ONLY for non-decoy sessions (`None` for decoy or diskless).
    #[inline]
    pub fn primary_wallet_path(&self) -> Option<&Path> {
        (!self.is_decoy())
            .then_some(self.wallet_path.as_deref())
            .flatten()
    }

    #[inline]
    pub fn network_seed(&self) -> &[u8; 32] {
        self.net_seed.as_bytes()
    }

    /// Canonical on-chain account [`Address`] for this context (preserved across key rotations).
    #[inline]
    pub fn account_address(&self) -> Address {
        self.active_account.address
    }

    /// Returns the distinct unrotated [`GenesisOwnerKeypair`] derived from `self.network_seed()`
    /// (separate from `self.active_account` which holds any rotated signing keypair).
    pub fn genesis_owner_keypair(&self) -> GenesisOwnerKeypair {
        GenesisOwnerKeypair::derive_from_network_seed(self.net_seed.as_bytes())
    }

    /// Resolves the role-isolated sidecar path for `kind` on `self.network`.
    pub fn sidecar_path(&self, kind: SidecarKind) -> Option<PathBuf> {
        let wp = self.wallet_path.as_deref()?;
        Some(self.sidecars.resolve_path(wp, self.network, kind))
    }

    /// Persists an authenticated `XCRABND1` rotated-account binding strictly inside `self.sidecars`
    /// and updates `self.active_account` in place.
    pub fn save_account_binding(&mut self, binding: &RotatedAccountBinding) -> io::Result<()> {
        if let Some(path) = self.sidecar_path(SidecarKind::AccountBinding) {
            save_account_binding_at(&path, binding)?;
        }
        if let Some(keypair) =
            xcr_sdk::account_keypair_for_scheme(self.net_seed.as_bytes(), binding.active_scheme)
        {
            self.active_account = ActiveAccount {
                address: binding.account_address,
                keypair,
                binding: *binding,
            };
        }
        Ok(())
    }

    /// Sends `request` over `self.transport` using its configured [`ContractWaitPolicy`],
    /// observing responses through `crate::silent_sos::observe` on the responding endpoint.
    pub fn rpc_call(&mut self, request: &NodeRpcRequest) -> io::Result<NodeRpcResponse> {
        let policy = self.transport.policy();
        self.call_with_policy(request, policy)
    }

    /// Sends `request` over `self.transport` with an explicit [`ContractWaitPolicy`], observing
    /// responses through `crate::silent_sos::observe` on the responding endpoint.
    pub fn call_with_policy(
        &mut self,
        request: &NodeRpcRequest,
        policy: ContractWaitPolicy,
    ) -> io::Result<NodeRpcResponse> {
        let mut responded_endpoint = self.transport.endpoints().first().copied();
        let mut observer = FnRpcObserver(|ev: RpcEvent<'_>| {
            if let RpcEvent::Succeeded { endpoint, .. } = ev {
                responded_endpoint = Some(endpoint);
            }
        });
        let resp = self
            .transport
            .call_with_policy_and_observer(request, policy, &mut observer)?;
        if let Some(ep) = responded_endpoint {
            crate::silent_sos::observe(ep, request, &resp);
        }
        Ok(resp)
    }

    /// Computes the exact protocol-canonical weight-scaled minimum fee in bits for `req` at
    /// `base_fee_bits`.
    pub fn required_min_fee_bits(&self, req: &NodeRpcRequest, base_fee_bits: u128) -> u128 {
        crate::helpers::weight_scaled_fee(base_fee_bits.max(MIN_BASE_FEE_BITS), req).bits()
    }

    /// Builds and signs a contract [`NodeRpcRequest`] whose fee is automatically scaled to cover
    /// its canonical wire weight at `base_fee_bits`.
    pub fn build_weighted_request<E>(
        &self,
        base_fee_bits: u128,
        build: impl FnMut(Amount) -> Result<NodeRpcRequest, E>,
    ) -> Result<(NodeRpcRequest, Amount), E> {
        let floor = base_fee_bits.max(MIN_BASE_FEE_BITS);
        crate::helpers::build_weight_fee_request(floor, Amount::from_bits(floor), build)
    }

    /// Returns a [`ShieldedPoolEngine`] bound explicitly to this context's network, active
    /// rotated binding, and role-scoped `.poolcache` sidecar.
    pub fn pool_engine(&self) -> ShieldedPoolEngine {
        ShieldedPoolEngine::from_network_seed(
            self.net_seed.as_bytes(),
            self.network,
            self.sidecar_path(SidecarKind::PoolScanCache),
            Some(self.active_account.binding),
        )
    }

    /// Constructs a [`WalletSession`] sharing this context's explicit network, seed, role, and
    /// active rotated binding (useful for running [`StealthSyncEngine`]).
    pub fn to_session(&self) -> WalletSession {
        let mut session = WalletSession::from_network_seed(
            *self.net_seed.as_bytes(),
            self.network,
            self.wallet_path.clone(),
            self.role,
        );
        session.binding = Some(self.active_account.binding);
        session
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
        xcr_secrets::owner_only::create_owner_only_dir(&dir).unwrap();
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
        xcr_secrets::owner_only::create_owner_only_dir(&fors_dir).unwrap();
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
            if f == &sos_path {
                // `restore_wallet` wipes the stale `.sos` file first, then `unlock()` arms
                // `silent_sos`, creating a fresh `SOS_KIT_FILE_LEN`-byte cover file (never the
                // old stale bytes).
                let cover = fs::read(&sos_path).unwrap();
                assert_eq!(cover.len(), xcr_sdk::SOS_KIT_FILE_LEN);
                assert_ne!(cover.as_slice(), b"rb2-m01-sidecar");
            } else {
                assert!(
                    !f.exists(),
                    "RB2-M01: wipe_all_sidecars left behind {}",
                    f.display()
                );
            }
        }
        // Direct `wipe_all_sidecars()` removes the `.sos` file completely as well.
        vault.wipe_all_sidecars().unwrap();
        assert!(!sos_path.exists());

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

    #[test]
    fn dm_b1_wallet_context_genesis_owner_keypair_and_hi32_missing_sidecars() {
        use std::time::Duration;

        let dir = scratch("dm-b1-ctx");
        let path = dir.join("credit.wallet");
        let real_seed = [0x31; 32];
        let real_wf = WalletFile::with_passphrase(
            &path,
            ZeroizingPassphrase::new("real-dm-b1-pass".to_owned()),
        );
        crate::save_wallet_seed(&real_wf, &real_seed).unwrap();
        let _decoy_seed =
            crate::duress_pin::set_duress_pin(&path, "real-dm-b1-pass", "decoy-dm-b1-pass", None)
                .unwrap();

        // 1. HI-32: `SidecarKind::PoolTarget` matches `private_default::pool_target_path`
        //    (`credit.wallet.pooltarget`), and `wipe_all_sidecars` cleans canonical `.pooltarget`,
        //    legacy `credit.pooltarget`, `.balance`, `offline-*.dat`, and `p2p_fiat_escrows.txt`!
        assert_eq!(
            SidecarKind::PoolTarget.path_for(&path, NetworkProfile::Mainnet),
            crate::private_default::pool_target_path(&path)
        );
        let canonical_pt = crate::private_default::pool_target_path(&path);
        let legacy_pt = path.with_extension("pooltarget");
        let balance_p = SidecarKind::Balance.path_for(&path, NetworkProfile::TestnetBeta);
        let offline_p = dir.join("offline-deadbeef-testnet.dat");
        let escrow_p = dir.join("p2p_fiat_escrows.txt");
        for f in [&canonical_pt, &legacy_pt, &balance_p, &offline_p, &escrow_p] {
            write_owner_only_file(f, b"stale-hi32").unwrap();
            assert!(f.exists());
        }
        WalletVault::wipe_all_sidecars_at(&path).unwrap();
        for f in [&canonical_pt, &legacy_pt, &balance_p, &offline_p, &escrow_p] {
            assert!(
                !f.exists(),
                "HI-32: wipe_all_sidecars_at left {}",
                f.display()
            );
        }

        // 2. DM-B1: `WalletContext` bundles explicit `NetworkProfile`, rotated `ActiveAccount`,
        //    `GenesisOwnerKeypair`, `SlotRole`, `SidecarScope`, and `RpcTransport` WITHOUT
        //    mutating process-global `CLI_NETWORK`!
        let prev_global_net = crate::cli_network();
        let vault_testnet = WalletVault::new(real_wf, NetworkProfile::TestnetBeta);
        let session = vault_testnet.unlock().unwrap();
        let mut ctx = session.into_context(RpcTransport::new(
            ["127.0.0.1:9400".parse().unwrap()],
            ContractWaitPolicy::fire_and_forget(Duration::from_millis(200)),
        ));
        assert_eq!(ctx.network, NetworkProfile::TestnetBeta);
        assert_eq!(crate::cli_network(), prev_global_net);
        assert!(!ctx.is_decoy());

        // Rotate account to SLH-DSA-256s: `GenesisOwnerKeypair` remains distinct from active keypair!
        let genesis_addr = ctx.genesis_owner_keypair().address();
        let genesis_pk = ctx.genesis_owner_keypair().public_key();
        ctx.save_account_binding(&RotatedAccountBinding {
            account_address: genesis_addr,
            active_scheme: SignatureScheme::SlhDsa256s,
            generation: 2,
        })
        .unwrap();
        assert_eq!(ctx.account_address(), genesis_addr);
        assert_eq!(
            ctx.active_account.public_key().scheme,
            SignatureScheme::SlhDsa256s
        );
        assert_ne!(ctx.active_account.public_key(), genesis_pk);

        // 3. Decoy unlock gets an isolated `SidecarScope::for_role` across EVERY `SidecarKind::ALL`!
        let decoy_vault = WalletVault::new(
            WalletFile::with_passphrase(
                &path,
                ZeroizingPassphrase::new("decoy-dm-b1-pass".to_owned()),
            ),
            NetworkProfile::TestnetBeta,
        );
        let decoy_ctx = decoy_vault
            .unlock()
            .unwrap()
            .into_context(RpcTransport::new(
                ["127.0.0.1:9400".parse().unwrap()],
                ContractWaitPolicy::fire_and_forget(Duration::from_millis(200)),
            ));
        assert!(decoy_ctx.is_decoy());
        for kind in SidecarKind::ALL {
            assert_ne!(
                decoy_ctx.sidecar_path(*kind),
                ctx.sidecar_path(*kind),
                "DM-B1: decoy sidecar {kind:?} must never collide with primary sidecar"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rb2_h3_shared_dir_restore_preserves_sibling_wallet_files_while_wiping_target_sidecars() {
        let dir = scratch("rb2-h3-siblings");
        let alice_path = dir.join("alice.wallet");
        let bob_path = dir.join("bob.wallet");
        let alice_seed = xcr_sdk::new_master_seed();
        let bob_seed_old = xcr_sdk::new_master_seed();
        let bob_seed_new = xcr_sdk::new_master_seed();
        crate::save_wallet_seed(&WalletFile::new(&alice_path), &alice_seed).unwrap();
        crate::save_wallet_seed(&WalletFile::new(&bob_path), &bob_seed_old).unwrap();
        assert!(has_sibling_wallets(&bob_path));
        assert!(has_sibling_wallets(&alice_path));

        let alice_addr = xcr_sdk::account_keypair(
            xcr_sdk::wallet_keys::network_seed_zeroizing(&alice_seed, NetworkProfile::Mainnet)
                .as_bytes(),
        )
        .address();
        let bob_addr_old = xcr_sdk::account_keypair(
            xcr_sdk::wallet_keys::network_seed_zeroizing(&bob_seed_old, NetworkProfile::Mainnet)
                .as_bytes(),
        )
        .address();

        // Alice's own sidecars + shared directory files in the same folder.
        let alice_binding =
            SidecarKind::AccountBinding.path_for(&alice_path, NetworkProfile::Mainnet);
        let alice_binding_appended =
            PathBuf::from(format!("{}.accountbinding", alice_path.display()));
        let alice_offline = dir.join(format!("offline-{}-mainnet.dat", alice_addr.short_hex()));
        let bob_offline = dir.join(format!("offline-{}-mainnet.dat", bob_addr_old.short_hex()));
        let swap_secrets = dir.join("swap-secrets.xcr");
        let fiat_escrows = dir.join("p2p_fiat_escrows.txt");
        let vault_ledger = dir.join(xcr_sdk::VAULT_LEDGER_FILE);
        let guardian_dir = dir.join("guardian");
        let guardian_key = guardian_dir.join("alice-guardian.key");
        let alice_travel = dir.join(format!("travel-rule-{}.xcr", alice_addr.short_hex()));
        let alice_receipts = dir.join(format!("receipts-mainnet-{}.xcr", alice_addr.short_hex()));
        let alice_deeds = dir.join(format!("deeds-{}-mainnet.dat", alice_addr.short_hex()));
        let alice_canc = dir.join(format!(
            "cancellable-{}-mainnet.dat",
            alice_addr.short_hex()
        ));

        xcr_secrets::owner_only::create_owner_only_dir(&guardian_dir).unwrap();
        for p in [
            &alice_binding,
            &alice_binding_appended,
            &alice_offline,
            &bob_offline,
            &swap_secrets,
            &fiat_escrows,
            &vault_ledger,
            &guardian_key,
            &alice_travel,
            &alice_receipts,
            &alice_deeds,
            &alice_canc,
        ] {
            write_owner_only_file(p, b"alice-protected").unwrap();
        }

        // Bob's own per-wallet stem-scoped sidecars (including legacy `.decoy.handlepins`).
        let bob_binding = SidecarKind::AccountBinding.path_for(&bob_path, NetworkProfile::Mainnet);
        let bob_pooltarget = crate::private_default::pool_target_path(&bob_path);
        let bob_rootpin = SidecarKind::RootPin.path_for(&bob_path, NetworkProfile::Mainnet);
        let bob_handlepins = crate::handles::handle_pins_path(&bob_path);
        let bob_legacy_decoy_pins =
            PathBuf::from(format!("{}.decoy.handlepins", bob_path.display()));
        let bob_balance = SidecarKind::Balance.path_for(&bob_path, NetworkProfile::Mainnet);
        for p in [
            &bob_binding,
            &bob_pooltarget,
            &bob_rootpin,
            &bob_handlepins,
            &bob_legacy_decoy_pins,
            &bob_balance,
        ] {
            write_owner_only_file(p, b"bob-stale").unwrap();
        }

        // Restoring `bob.wallet` MUST wipe Bob's own sidecars while preserving 100% of Alice's
        // sidecars AND all un-namespaced shared-directory files!
        let bob_vault = WalletVault::new(WalletFile::new(&bob_path), NetworkProfile::Mainnet);
        let restored = bob_vault.restore_wallet(&bob_seed_new, true).unwrap();
        assert_eq!(restored.master_seed(), &bob_seed_new);

        for p in [
            &bob_binding,
            &bob_pooltarget,
            &bob_rootpin,
            &bob_handlepins,
            &bob_legacy_decoy_pins,
            &bob_balance,
        ] {
            assert!(
                !p.exists(),
                "RB2-H3: Bob's own sidecar {} must be wiped on restore",
                p.display()
            );
        }
        for p in [
            &alice_path,
            &alice_binding,
            &alice_binding_appended,
            &alice_offline,
            &swap_secrets,
            &fiat_escrows,
            &vault_ledger,
            &guardian_key,
            &alice_travel,
            &alice_receipts,
            &alice_deeds,
            &alice_canc,
        ] {
            assert!(
                p.exists(),
                "RB2-H3: sibling wallet / shared file {} MUST remain intact!",
                p.display()
            );
        }

        // Explicit `wipe_all_sidecars_for_owner(&bob_addr_old.short_hex())` removes ONLY Bob's
        // tagged offline file while still leaving Alice's offline file and shared files intact!
        bob_vault
            .wipe_all_sidecars_for_owner(&bob_addr_old.short_hex())
            .unwrap();
        assert!(!bob_offline.exists());
        assert!(alice_offline.exists());
        assert!(swap_secrets.exists());
        assert!(fiat_escrows.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
