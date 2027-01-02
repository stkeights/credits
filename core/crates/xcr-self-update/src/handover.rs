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

//! Who may publish the releases this node installs (`docs/UPGRADES.md` §11).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[UPGRADE-ABI-FROZEN]`: `AnnounceNodeRelease` `format=` routing, authority-chain tracking,
//!   and miner-signal gating enforce upgrade eligibility across mixed node versions; breaking
//!   edits stall rollouts. Pure frozen `format=` document classification, side-document routing,
//!   and installability verification delegate to `xcr_wire_protocol::{update_abi, release_wire}`.
//!
//! Installability checks delegate to [`xcr_wire_protocol::release_wire::verify_release_installable`]:
//! - On Mainnet, enforces the **Frozen Mainnet Protocol Invariant** (`protocol_version ==
//!   max_known_version()` and immutable `RuleSchedule` with zero `PauseModule` entries).
//! - In Phase 2 (`ReleaseAuthorityPhase::Network { .. }`), ALWAYS requires a full compute window
//!   and `>= 85%` compute supermajority plus continuous grace period (never fails open on an
//!   empty compute window).
//! - Stores miner build signals in one bounded compact log file per tracked digest
//!   (`releases/signals/<digest>.log`, capped at `MAX_TRACKED_RELEASE_BUILDS` files and
//!   `MAX_SIGNERS_PER_RELEASE_DIGEST` records per digest) instead of creating per-signer files
//!   (WAL Audit C-10).

use std::io::Write;

use super::*;
use xcr_consensus::{QuorumCommittee, SealCertificate};
use xcr_primitives::ChainDomain;
use xcr_release::{
    ReleaseBuildSignal, ReleasePolicyRotation, RotationRefused, verify_release_authority_at_epoch,
};
use xcr_wire_protocol::p2p::SealHeader;
use xcr_wire_protocol::release_wire::{
    CHECKPOINT_SEAL_EXT_MAGIC, MAX_RELEASE_POLICY_CHAIN, MAX_RELEASE_POLICY_REPLAY_ROTATIONS,
    MAX_RELEASE_SIGNAL_BYTES, MAX_SIGNAL_LOG_BYTES, MAX_SIGNERS_PER_RELEASE_DIGEST,
    MAX_TRACKED_RELEASE_BUILDS, PRE_SUNSET_ROTATION_EXT_MAGIC, ReleaseInstallContext,
    ReleaseInstallRefused, ReleaseInstallVerdict, check_frozen_mainnet_release, decode_signal_log,
    encode_signal_log_record, verify_release_installable,
};
pub use xcr_wire_protocol::update_abi::is_release_side_document;
use xcr_wire_protocol::update_abi::{ReleaseDocumentKind, classify_release_document};

/// Verified per-share work and signaling record passed to
/// [`NodeSwarmUpdater::on_epoch_sealed_from_shares`] (`C-C04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealedShareWork {
    pub author: Address,
    pub weight: u64,
    pub signal_bits: u32,
    pub release_digest: Option<Hash32>,
}

impl SealedShareWork {
    /// Constructs a [`SealedShareWork`] from an author address, verified PoNC weight, share
    /// `signal_bits`, and optional release build digest.
    #[must_use]
    pub const fn new(
        author: Address,
        weight: u64,
        signal_bits: u32,
        release_digest: Option<Hash32>,
    ) -> Self {
        Self {
            author,
            weight,
            signal_bits,
            release_digest,
        }
    }

    /// Constructs a [`SealedShareWork`] directly from a verified [`ComputeShare`], automatically
    /// extracting `share.release_digest` whenever `release_digest` is `None` (`S2-4.1`).
    #[must_use]
    pub const fn from_compute_share(share: &ComputeShare, release_digest: Option<Hash32>) -> Self {
        let effective_digest = match release_digest {
            Some(d) => Some(d),
            None => share.release_digest,
        };
        Self {
            author: share.author,
            weight: share.verified_weight,
            signal_bits: share.signal_bits,
            release_digest: effective_digest,
        }
    }

    /// Constructs a [`SealedShareWork`] directly from a verified [`ComputeShare`], ingesting its
    /// embedded `share.release_digest` directly into `CompactSealedComputeWindow` (`S2-4.1`).
    #[must_use]
    pub const fn from_share(share: &ComputeShare) -> Self {
        Self::from_compute_share(share, share.release_digest)
    }
}

/// Hard cap on verified on-chain seal checkpoint commitments cached in RAM (`S4-07`).
const MAX_TRUSTED_CHECKPOINT_DIGESTS: usize = 64;

/// The replacement policies this node accepted, in order (checkpointed for 1,000+ years, `[S3-03]`).
const AUTHORITY_CHAIN_FILE: &str = "authority_chain.txt";
/// Acceptance epochs recorded per verified rotation digest (`<64-hex> <epoch>`) so pre-sunset
/// legacy `K0 -> P1` rotations without an embedded `rotation_epoch` survive restarts past the
/// 10-year founder sunset (`SC-HIGH-04`).
const AUTHORITY_CHAIN_EPOCHS_FILE: &str = "authority_chain_epochs.txt";
/// The handover epoch, once the keys retired, custodian activity epoch, and when each build was
/// first seen backed.
const HANDOVER_FILE: &str = "handover.txt";
/// Scalable compact compute window persisted in canonical `XCRCW02` binary format (`< 2 MiB` even
/// at 1B miners, `[S3-04]`).
const COMPACT_COMPUTE_WINDOW_BIN_FILE: &str = "compact_compute_window.bin";
/// Optional text fallback for [`CompactSealedComputeWindow`] (`XCR_COMPACT_COMPUTE_WINDOW_V2`).
const COMPACT_COMPUTE_WINDOW_TEXT_FILE: &str = "compact_compute_window.txt";
/// Legacy compute window closed buckets (read-only migration & small-network compatibility).
const COMPUTE_WINDOW_FILE: &str = "compute_window.txt";
/// Legacy compute window open bucket (read-only migration & small-network compatibility).
const COMPUTE_WINDOW_OPEN_FILE: &str = "compute_window_open.txt";
/// Maximum legacy distinct miners before skipping redundant legacy text writes (`[S3-04]`).
const MAX_LEGACY_COMPUTE_WINDOW_PERSIST_MINERS: usize = 4_096;
/// Compact per-digest signal logs (`<digest>.log`), capped at `MAX_TRACKED_RELEASE_BUILDS` files.
pub(super) const SIGNALS_DIR: &str = "signals";

impl NodeSwarmUpdater {
    /// Uses `rules` for the compute window and the grace period instead of the 30 days of §3,
    /// which every network uses. For tests.
    pub fn with_handover_rules(mut self, rules: ReleaseHandoverRules) -> Self {
        self.handover_rules = rules;
        self.load_release_authority_state();
        self
    }

    fn load_compute_window(&self) -> (SealedComputeWindow, bool) {
        let dir = self.releases_dir();
        let closed_path = dir.join(COMPUTE_WINDOW_FILE);
        let open_path = dir.join(COMPUTE_WINDOW_OPEN_FILE);
        let closed = if crate::binary_swap::ensure_not_symlink(&closed_path).is_ok() {
            fs::read_to_string(&closed_path).unwrap_or_default()
        } else {
            String::new()
        };
        let open = if crate::binary_swap::ensure_not_symlink(&open_path).is_ok() {
            fs::read_to_string(&open_path).unwrap_or_default()
        } else {
            String::new()
        };
        let expected_window = self.handover_rules.window_epochs.max(1);
        let mismatched = open
            .lines()
            .find_map(|l| l.trim().strip_prefix("window="))
            .and_then(|v| v.trim().parse::<u64>().ok())
            .is_some_and(|w| w != expected_window);
        (
            SealedComputeWindow::from_text(&(closed + &open), expected_window),
            mismatched,
        )
    }

    /// Loads [`CompactSealedComputeWindow`] from `<data_dir>/releases/compact_compute_window.bin`
    /// (`XCRCW02`) or `.txt` (`XCR_COMPACT_COMPUTE_WINDOW_V2`), automatically migrating any legacy
    /// `compute_window.txt` + `signals/*.log` via [`CompactSealedComputeWindow::from_legacy_window`]
    /// (`[S3-04]`).
    ///
    /// Returns `(window, loaded_from_compact_file, window_epochs_mismatch_on_disk)`.
    fn load_compact_compute_window(&self) -> (CompactSealedComputeWindow, bool, bool) {
        let dir = self.releases_dir();
        let expected_window = self.handover_rules.window_epochs.max(1);
        let bin_path = dir.join(COMPACT_COMPUTE_WINDOW_BIN_FILE);
        if crate::binary_swap::ensure_not_symlink(&bin_path).is_ok()
            && let Ok(bytes) = crate::binary_swap::read_regular_bytes(&bin_path)
            && let Some(parsed) = CompactSealedComputeWindow::from_bytes(&bytes)
        {
            if parsed.window_epochs() == expected_window {
                return (parsed, true, false);
            }
            return (
                CompactSealedComputeWindow::new(expected_window),
                false,
                true,
            );
        }

        let txt_path = dir.join(COMPACT_COMPUTE_WINDOW_TEXT_FILE);
        if crate::binary_swap::ensure_not_symlink(&txt_path).is_ok()
            && let Ok(text) = fs::read_to_string(&txt_path)
        {
            if let Some(parsed) = CompactSealedComputeWindow::from_text(&text, expected_window) {
                return (parsed, true, false);
            }
            let mismatched = text
                .lines()
                .find_map(|l| l.trim().strip_prefix("window="))
                .and_then(|v| v.trim().parse::<u64>().ok())
                .is_some_and(|w| w != expected_window);
            if mismatched {
                return (
                    CompactSealedComputeWindow::new(expected_window),
                    false,
                    true,
                );
            }
        }

        // Legacy upgrade migration (`[S3-04]`): preserve any pre-existing compute window + signals.
        if self.compute_window.last_epoch().is_some() {
            let migrated =
                CompactSealedComputeWindow::from_legacy_window(&self.compute_window, &self.signals);
            if migrated.window_epochs() == expected_window {
                let bytes = migrated.to_bytes();
                if bytes.len() <= xcr_release::MAX_COMPACT_COMPUTE_WINDOW_BYTES
                    && let Err(err) = fs::create_dir_all(&dir).and_then(|()| {
                        crate::binary_swap::write_regular_file_atomically(&bin_path, &bytes)
                    })
                {
                    eprintln!(
                        "[self-update] warning: failed persisting migrated compact compute window: {err}"
                    );
                }
                return (migrated, false, false);
            }
        }

        (
            CompactSealedComputeWindow::new(expected_window),
            false,
            false,
        )
    }

    fn save_compact_compute_window(&self) -> io::Result<()> {
        let bytes = self.compact_compute_window.to_bytes();
        if bytes.len() > xcr_release::MAX_COMPACT_COMPUTE_WINDOW_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "compact compute window exceeds MAX_COMPACT_COMPUTE_WINDOW_BYTES",
            ));
        }
        let dir = self.releases_dir();
        fs::create_dir_all(&dir)?;
        crate::binary_swap::write_regular_file_atomically(
            &dir.join(COMPACT_COMPUTE_WINDOW_BIN_FILE),
            &bytes,
        )
    }

    /// Last sealed epoch recorded in either the compact or legacy compute window.
    pub(super) fn last_observed_compute_epoch(&self) -> Option<u64> {
        match (
            self.compact_compute_window.last_epoch(),
            self.compute_window.last_epoch(),
        ) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Best known consensus epoch from persisted compute window, custodian activity, and Phase 2
    /// handover metadata.
    pub(super) fn current_authority_eval_epoch(&self) -> u64 {
        let phase_epoch = match self.phase {
            ReleaseAuthorityPhase::Keyholders => 0,
            ReleaseAuthorityPhase::Network {
                keys_retired_at_epoch,
            } => keys_retired_at_epoch,
        };
        self.last_observed_compute_epoch()
            .unwrap_or(0)
            .max(self.last_custodian_activity_epoch)
            .max(phase_epoch)
            .max(self.custodian_sunset_epoch.unwrap_or(0))
    }

    /// Who may publish releases now (persisted phase, irreversibly retired once either the
    /// ledger handover OR custodian inactivity sunset latches, `DA-C2-01`).
    pub const fn release_phase(&self) -> ReleaseAuthorityPhase {
        match (self.phase, self.custodian_sunset_epoch) {
            (
                ReleaseAuthorityPhase::Network {
                    keys_retired_at_epoch,
                },
                Some(sunset_epoch),
            ) => ReleaseAuthorityPhase::Network {
                keys_retired_at_epoch: if keys_retired_at_epoch < sunset_epoch {
                    keys_retired_at_epoch
                } else {
                    sunset_epoch
                },
            },
            (ReleaseAuthorityPhase::Keyholders, Some(sunset_epoch)) => {
                ReleaseAuthorityPhase::Network {
                    keys_retired_at_epoch: sunset_epoch,
                }
            }
            (phase, None) => phase,
        }
    }

    /// Effective release authority phase at `current_epoch`, automatically enforcing
    /// [`xcr_release::CUSTODIAN_INACTIVITY_SUNSET_EPOCHS`] (`5 years`) into keyholder-free Phase 2
    /// if all custodians disappear (`[S3-03]`, `DA-C2-01`). Once custodian inactivity sunset has
    /// latched, NEVER reverts back to `Keyholders`.
    pub const fn effective_release_phase(&self, current_epoch: u64) -> ReleaseAuthorityPhase {
        if let Some(sunset_epoch) = self.custodian_sunset_epoch {
            return match self.phase {
                ReleaseAuthorityPhase::Network {
                    keys_retired_at_epoch,
                } => ReleaseAuthorityPhase::Network {
                    keys_retired_at_epoch: if keys_retired_at_epoch < sunset_epoch {
                        keys_retired_at_epoch
                    } else {
                        sunset_epoch
                    },
                },
                ReleaseAuthorityPhase::Keyholders => ReleaseAuthorityPhase::Network {
                    keys_retired_at_epoch: sunset_epoch,
                },
            };
        }
        effective_release_phase(
            self.phase,
            current_epoch,
            self.last_custodian_activity_epoch,
        )
    }

    /// Phase passed into `xcr-protocol`'s `ReleaseInstallContext`:
    /// - When `custodian_sunset_epoch` is set and `epoch` is at or past
    ///   `last_custodian_activity_epoch + CUSTODIAN_INACTIVITY_SUNSET_EPOCHS`, passing
    ///   `self.phase` lets `verify_release_installable` report
    ///   `custodian_inactivity_sunset_triggered = true` and disable unanimous emergency grace.
    /// - If a caller queries an earlier `epoch` after sunset already latched, passing
    ///   `self.effective_release_phase(epoch)` (`Network`) guarantees keyholder governance can
    ///   NEVER revive even under clock regression (`DA-C2-01`).
    pub(super) const fn protocol_install_phase(&self, epoch: u64) -> ReleaseAuthorityPhase {
        match self.custodian_sunset_epoch {
            Some(_) => {
                if epoch.saturating_sub(self.last_custodian_activity_epoch)
                    >= xcr_release::CUSTODIAN_INACTIVITY_SUNSET_EPOCHS
                {
                    self.phase
                } else {
                    self.effective_release_phase(epoch)
                }
            }
            None => self.phase,
        }
    }

    /// Latest epoch at which the active keyholder authority signed a release or policy rotation.
    pub const fn last_custodian_activity_epoch(&self) -> u64 {
        self.last_custodian_activity_epoch
    }

    /// Highest build number ever accepted with valid keyholder signatures (`DA-C2-01`).
    pub const fn highest_keyholder_build(&self) -> u64 {
        self.highest_keyholder_build
    }

    /// Irreversible epoch at which custodian inactivity sunset permanently retired keyholder
    /// override, if triggered (`DA-C2-01`).
    pub const fn custodian_sunset_epoch(&self) -> Option<u64> {
        self.custodian_sunset_epoch
    }

    /// Scalable per-epoch aggregated PoNC-work release window (`< 2 MiB` even at 1B miners, `[S3-04]`).
    pub const fn compact_compute_window(&self) -> &CompactSealedComputeWindow {
        &self.compact_compute_window
    }

    /// Current basis-point compute backing (`0..=10_000`) for `build_hash`.
    ///
    /// Uses the fail-closed maximum total PoNC work across compact and legacy windows so partial
    /// legacy subsets can never inflate basis points, while seamlessly reflecting both in-tally
    /// work digests and verified off-chain `ReleaseBuildSignal`s (`C-C04`).
    pub fn build_backing_bps(&self, build_hash: &Hash32) -> u64 {
        let compact_total = self.compact_compute_window.total_physical_ponc_work();
        let compact_bps = if compact_total > 0 {
            self.compact_compute_window.backing_bps(build_hash)
        } else {
            0
        };
        let legacy_total = self.compute_window.total_weight();
        let denom = compact_total.max(legacy_total);
        let legacy_bps = if denom > 0 && legacy_total > 0 {
            self.signals
                .backing_bps(build_hash, &self.compute_window.weights(), denom)
        } else {
            0
        };
        compact_bps.max(legacy_bps)
    }

    /// Selects the compact window for [`ReleaseInstallContext`], falling back to full-weight
    /// `compute_window + signals` only when `compute_window` holds 100% of observed physical PoNC
    /// work and off-chain miner signals already reached supermajority ahead of compact rebuild
    /// (`C-C04`).
    pub(super) fn compact_window_for_install(
        &self,
        build_hash: &Hash32,
    ) -> Option<&CompactSealedComputeWindow> {
        if !self.compact_compute_window.is_backed(build_hash)
            && self.compute_window.covers_full_window()
            && self.compute_window.total_weight()
                >= self.compact_compute_window.total_physical_ponc_work()
            && self.signals.is_backed(
                build_hash,
                &self.compute_window.weights(),
                self.compute_window.total_weight(),
            )
        {
            None
        } else {
            Some(&self.compact_compute_window)
        }
    }

    /// Active miner weight table used to admit off-chain `ReleaseBuildSignal`s (`C-C04`): combines
    /// `compute_window.weights()` with any tracked authors from `compact_compute_window` so calls
    /// to `on_epoch_sealed_with_tally`, `on_epoch_sealed_from_shares`, or compact-only restarts
    /// never deadlock miner signal ingestion with `NotAComputeNode`.
    fn active_miner_eligibility_weights(&self) -> BTreeMap<Address, u64> {
        let mut weights = self.compute_window.weights();
        for (addr, work) in self.compact_compute_window.tracked_window_authors() {
            if work > 0 {
                weights
                    .entry(addr)
                    .or_insert_with(|| u64::try_from(work).unwrap_or(u64::MAX));
            }
        }
        weights
    }

    /// `true` when `build_hash` is currently backed by `>= 85%` of a full sealed compute window.
    pub fn is_build_backed(&self, build_hash: &Hash32) -> bool {
        self.build_backed(build_hash)
    }

    /// The authority a release must be signed by while the keys hold.
    pub fn current_release_authority(&self) -> &ReleaseAuthority {
        self.chain.head()
    }

    /// Compacted checkpoint summarizing the authority chain prefix (`[S3-03]`).
    pub fn authority_chain_checkpoint(&self) -> ReleaseAuthorityCheckpoint {
        self.chain.checkpoint()
    }

    /// Total verified policy rotations applied across the full lifetime of this authority chain
    /// (compacted + active rolling window, supporting 1,000+ years / `> 64` rotations, `[S3-03]`).
    pub fn authority_chain_total_rotations(&self) -> u64 {
        self.chain.total_rotations()
    }

    /// Serialized checkpointed authority chain text (`XCR_RELEASE_AUTHORITY_CHECKPOINT_V1` header
    /// when compacted/anchored + active rotations) for durable storage or peer bootstrap.
    pub fn authority_chain_stored_text(&self) -> String {
        self.chain.to_checkpointed_text()
    }

    /// Previews the compacted [`ReleaseAuthorityCheckpoint`] (including its deterministic
    /// `checkpoint_digest()` and `seal_extension_commitment()`) for all current rotations WITHOUT
    /// mutating `self.chain` or wiping `proof_rotations` (`EX-07`).
    #[must_use]
    pub fn preview_compacted_authority_checkpoint(&self) -> ReleaseAuthorityCheckpoint {
        let mut staged = self.chain.clone();
        staged.compact_and_anchor(Hash32::ZERO)
    }

    /// Compacts all active policy rotations into a finalized [`ReleaseAuthorityCheckpoint`]
    /// anchored to `seal_header_hash` and persists the checkpointed chain durably BEFORE mutating
    /// `self.chain` (`[S3-03]`, `S3-DIFF-REDTEAM` P2 #1).
    pub fn compact_and_anchor_authority_chain(
        &mut self,
        seal_header_hash: Hash32,
    ) -> io::Result<ReleaseAuthorityCheckpoint> {
        let mut staged = self.chain.clone();
        let checkpoint = staged.compact_and_anchor(seal_header_hash);
        let dir = self.releases_dir();
        fs::create_dir_all(&dir)?;
        durable_write(
            &dir.join(AUTHORITY_CHAIN_FILE),
            &staged.to_checkpointed_text(),
        )?;
        self.chain = staged;
        Ok(checkpoint)
    }

    /// Compacts all active policy rotations into a pruned seal-anchored
    /// [`ReleaseAuthorityCheckpoint`] at `seal_anchor_epoch` (clearing `proof_rotations` so gossip
    /// and disk state stay compact past Rotation `#65` and Rotation `#4,097`, `S4-07`) and persists
    /// the checkpointed chain durably BEFORE mutating `self.chain` (`S3-DIFF-REDTEAM` P2 #1).
    ///
    /// **Fail-closed safety (`EX-07`):** Refuses to wipe `proof_rotations` UNLESS
    /// `seal_header_hash != Hash32::ZERO` AND `self.trusted_checkpoint_digests` already contains
    /// the verified on-chain `SealHeader::extensions` commitment `(seal_header_hash,
    /// seal_anchor_epoch.0)` for this exact `checkpoint.checkpoint_digest()`. This prevents
    /// callers from pruning `proof_rotations` against an ordinary unanchored seal and bricking
    /// restarts!
    pub fn compact_and_anchor_authority_chain_pruned(
        &mut self,
        seal_header_hash: Hash32,
        seal_anchor_epoch: EpochId,
    ) -> io::Result<ReleaseAuthorityCheckpoint> {
        if seal_header_hash == Hash32::ZERO {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SECURITY ALERT: refusing to prune release authority proof_rotations without a non-zero on-chain seal anchor",
            ));
        }
        let mut staged = self.chain.clone();
        let checkpoint = staged.compact_and_anchor_pruned(seal_header_hash, seal_anchor_epoch);
        let ck_digest = checkpoint.checkpoint_digest();
        let trusted_anchor = self.trusted_checkpoint_digests.get(&ck_digest).copied();
        if trusted_anchor != Some((seal_header_hash, seal_anchor_epoch.0)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "SECURITY ALERT: refusing to prune release authority proof_rotations without a verified on-chain SealHeader::extensions commitment for checkpoint {} at seal {} (epoch {})",
                    ck_digest.to_hex(),
                    seal_header_hash.to_hex(),
                    seal_anchor_epoch.0
                ),
            ));
        }
        let dir = self.releases_dir();
        fs::create_dir_all(&dir)?;
        durable_write(
            &dir.join(AUTHORITY_CHAIN_FILE),
            &staged.to_checkpointed_text(),
        )?;
        self.chain = staged;
        Ok(checkpoint)
    }

    /// Verifies that `seal_header` + `seal_cert` durably commit to the compacted checkpoint digest
    /// inside `seal_header.extensions` (`XCRC || checkpoint_digest`), registers that verified
    /// on-chain commitment, and then atomically compacts & prunes `proof_rotations` (`EX-07`).
    pub fn compact_and_anchor_authority_chain_pruned_with_seal(
        &mut self,
        seal_header: &SealHeader,
        seal_cert: &SealCertificate,
        chain_domain: &ChainDomain,
        committee: &QuorumCommittee,
    ) -> io::Result<ReleaseAuthorityCheckpoint> {
        let preview = self.preview_compacted_authority_checkpoint();
        let expected_digest = preview.checkpoint_digest();
        let registered = self
            .register_verified_seal_checkpoint_commitment(
                seal_header,
                seal_cert,
                chain_domain,
                committee,
            )
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
        if !registered.contains(&expected_digest) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "SECURITY ALERT: SealHeader::extensions at epoch {} does not commit to release authority checkpoint {}",
                    seal_header.epoch.0,
                    expected_digest.to_hex()
                ),
            ));
        }
        let seal_id = PreSunsetAnchor::seal_header_id(chain_domain, seal_header);
        self.compact_and_anchor_authority_chain_pruned(seal_id, seal_header.epoch)
    }

    /// Registers any verified framed `XCRC || checkpoint_digest` commitments carried inside a
    /// BFT-certified finalized on-chain [`SealHeader`] so subsequent P2P `AuthorityCheckpoint`
    /// documents anchored to that seal can be ingested cleanly via [`Self::ingest_release_document`]
    /// (`S4-07`, `S3-DIFF-REDTEAM` P2 #6).
    pub fn register_verified_seal_checkpoint_commitment(
        &mut self,
        seal_header: &SealHeader,
        seal_cert: &SealCertificate,
        chain_domain: &ChainDomain,
        committee: &QuorumCommittee,
    ) -> Result<Vec<Hash32>, String> {
        let seal_id = PreSunsetAnchor::seal_header_id(chain_domain, seal_header);
        if seal_cert.epoch != seal_header.epoch
            || seal_cert.seal_id != seal_id
            || !seal_cert.verify(chain_domain, committee)
        {
            return Err("SECURITY ALERT: seal certificate verification failed".to_owned());
        }
        let found = extract_framed_seal_checkpoint_digests(&seal_header.extensions);
        for &digest in &found {
            self.note_trusted_seal_checkpoint_digest(digest, seal_id, seal_header.epoch.0);
        }
        Ok(found)
    }

    /// Records an already-verified on-chain finalized seal commitment `(checkpoint_digest,
    /// seal_id, seal_epoch)` so pruned `AuthorityCheckpoint` documents gossiped over P2P verify
    /// against this trusted on-chain anchor (`S4-07`).
    pub fn note_trusted_seal_checkpoint_digest(
        &mut self,
        checkpoint_digest: Hash32,
        seal_id: Hash32,
        seal_epoch: u64,
    ) {
        if !self
            .trusted_checkpoint_digests
            .contains_key(&checkpoint_digest)
            && self.trusted_checkpoint_digests.len() >= MAX_TRUSTED_CHECKPOINT_DIGESTS
            && let Some(oldest) = self
                .trusted_checkpoint_digests
                .iter()
                .min_by_key(|(_, (_, ep))| *ep)
                .map(|(k, _)| *k)
        {
            self.trusted_checkpoint_digests.remove(&oldest);
        }
        self.trusted_checkpoint_digests
            .insert(checkpoint_digest, (seal_id, seal_epoch));
    }

    /// The replacement policies from the pinned authority (or compacted checkpoint) to the current
    /// one, as text, to hand to a peer before a manifest the current authority signed.
    ///
    /// Whenever `self.chain.compacted_rotations() > 0` (past Rotation `#65` or explicitly
    /// compacted), emits the [`ReleaseAuthorityCheckpoint`] text FIRST (pruned when seal-anchored,
    /// `S4-07`) followed by the active rolling window `rotations()` so new P2P nodes sync cleanly
    /// past Rotation `#65` and past Rotation `#4,097`.
    pub fn authority_chain_texts(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(
            self.chain.rotations().len() + usize::from(self.chain.compacted_rotations() > 0),
        );
        if self.chain.compacted_rotations() > 0 {
            let ck = self.chain.checkpoint();
            let emitted_ck = if ck.proof_rotations.is_empty() {
                ck
            } else if let Some(seal_id) = ck.anchor_seal_hash
                && seal_id != Hash32::ZERO
                && self
                    .trusted_checkpoint_digests
                    .get(&ck.checkpoint_digest())
                    .is_some_and(|&(trusted_sid, _)| trusted_sid == seal_id)
            {
                ck.pruned_for_seal_anchor(seal_id)
            } else {
                ck
            };
            out.push(emitted_ck.to_text());
        }
        out.extend(
            self.chain
                .rotations()
                .iter()
                .map(ReleasePolicyRotation::to_text),
        );
        out
    }

    /// Takes a release document from a peer or the operator: a manifest, a replacement policy,
    /// a verified authority checkpoint (`S4-07`), or a build signal. `Ok(true)` the first time it
    /// is accepted, so the caller passes it on.
    pub fn ingest_release_document(
        &mut self,
        text: &str,
        active_epoch: u64,
    ) -> Result<bool, String> {
        if self.refuses_releases {
            return Err(REFUSING_RELEASES.to_owned());
        }
        match classify_release_document(text) {
            ReleaseDocumentKind::Manifest => self.ingest_manifest(text, active_epoch),
            ReleaseDocumentKind::Rotation => self.ingest_policy_rotation(text, active_epoch),
            ReleaseDocumentKind::Signal => self.ingest_build_signal(text),
            ReleaseDocumentKind::AuthorityCheckpoint => {
                self.ingest_authority_checkpoint(text, active_epoch)
            }
            ReleaseDocumentKind::Unknown => Err("unknown release document".to_owned()),
        }
    }

    /// Verifies and ingests a P2P [`ReleaseAuthorityCheckpoint`] (`XCR_RELEASE_AUTHORITY_CHECKPOINT_V1`,
    /// `S4-07`):
    /// - If `checkpoint.checkpoint_digest()` matches a verified on-chain seal commitment registered
    ///   via [`Self::register_verified_seal_checkpoint_commitment`] /
    ///   [`Self::note_trusted_seal_checkpoint_digest`] (including pruned checkpoints past Rotation
    ///   `#4,097`), verifies via [`ReleaseAuthorityChain::try_from_trusted_checkpoint_digest`].
    /// - Otherwise, if `checkpoint.proof_rotations` is non-empty, verifies directly against the
    ///   pinned `root` via [`ReleaseAuthorityChain::try_from_verified_checkpoint`].
    /// - Unverified or unanchored pruned checkpoints fail closed.
    pub fn ingest_authority_checkpoint(
        &mut self,
        text: &str,
        active_epoch: u64,
    ) -> Result<bool, String> {
        self.ingest_authority_checkpoint_with_anchor(text, active_epoch, None)
    }

    /// Like [`Self::ingest_authority_checkpoint`], accepting an optional BFT-certified
    /// [`PreSunsetAnchor`] when verifying an unpruned checkpoint containing a founder rotation at
    /// or after Year 10 (`P-C05`, `S4-07`).
    pub fn ingest_authority_checkpoint_with_anchor(
        &mut self,
        text: &str,
        active_epoch: u64,
        pre_sunset_anchor: Option<(&PreSunsetAnchor, &ChainDomain, &QuorumCommittee)>,
    ) -> Result<bool, String> {
        if self.refuses_releases {
            return Err(REFUSING_RELEASES.to_owned());
        }
        if let Err(err) = self.latch_custodian_sunset(active_epoch) {
            return Err(format!(
                "failed persisting custodian sunset state at epoch {active_epoch}: {err}"
            ));
        }
        let mut checkpoint = ReleaseAuthorityCheckpoint::from_text(text)
            .ok_or_else(|| "malformed release authority checkpoint".to_owned())?;
        let root = *self.chain.root();
        let ck_digest = checkpoint.checkpoint_digest();

        let new_chain = if let Some(&(trusted_seal_id, trusted_seal_epoch)) =
            self.trusted_checkpoint_digests.get(&ck_digest)
        {
            if checkpoint.anchor_seal_hash != Some(trusted_seal_id)
                || checkpoint
                    .seal_anchor_epoch
                    .is_some_and(|ep| ep != trusted_seal_epoch)
            {
                return Err(
                    "SECURITY ALERT: refused release authority checkpoint with mismatched seal anchor"
                        .to_owned(),
                );
            }
            // RB1-H1: `checkpoint_digest()` does NOT cover peer-supplied `proof_rotations`.
            // Strip `proof_rotations` UNLESS `verify_checkpoint_against_root` also succeeds over
            // them so forged or partial `proof_rotations` can NEVER be persisted into
            // `authority_chain.txt` (which would fail verification and reset to `root` on restart).
            if !checkpoint.proof_rotations.is_empty()
                && checkpoint
                    .verify_checkpoint_against_root(
                        &root,
                        Some(EpochId(active_epoch)),
                        pre_sunset_anchor,
                    )
                    .is_err()
            {
                checkpoint.proof_rotations.clear();
            }
            ReleaseAuthorityChain::try_from_trusted_checkpoint_digest(
                checkpoint.clone(),
                &root,
                &ck_digest,
            )
            .map_err(|why| format!("SECURITY ALERT: refused release authority checkpoint: {why}"))?
        } else if !checkpoint.proof_rotations.is_empty() {
            ReleaseAuthorityChain::try_from_verified_checkpoint(
                checkpoint.clone(),
                &root,
                Some(EpochId(active_epoch)),
                pre_sunset_anchor,
            )
            .map_err(|why| format!("SECURITY ALERT: refused release authority checkpoint: {why}"))?
        } else {
            return Err(
                "SECURITY ALERT: refused unanchored pruned release authority checkpoint".to_owned(),
            );
        };

        self.install_verified_checkpoint_chain(
            new_chain,
            &checkpoint,
            active_epoch,
            pre_sunset_anchor,
        )
    }

    /// Directly verifies a (possibly pruned) [`ReleaseAuthorityCheckpoint`] text against a
    /// finalized on-chain [`SealHeader`] + [`SealCertificate`] and installs it if it advances or
    /// anchors this node's authority chain (`S4-07`).
    pub fn ingest_sealed_authority_checkpoint(
        &mut self,
        text: &str,
        seal_header: &SealHeader,
        seal_cert: &SealCertificate,
        chain_domain: &ChainDomain,
        committee: &QuorumCommittee,
        active_epoch: u64,
    ) -> Result<bool, String> {
        if self.refuses_releases {
            return Err(REFUSING_RELEASES.to_owned());
        }
        if let Err(err) = self.latch_custodian_sunset(active_epoch) {
            return Err(format!(
                "failed persisting custodian sunset state at epoch {active_epoch}: {err}"
            ));
        }
        let mut checkpoint = ReleaseAuthorityCheckpoint::from_text(text)
            .ok_or_else(|| "malformed release authority checkpoint".to_owned())?;
        let root = *self.chain.root();
        // RB1-H1: Strip peer-supplied `proof_rotations` UNLESS `verify_checkpoint_against_root`
        // also succeeds over them so forged/partial `proof_rotations` are never persisted into
        // `authority_chain.txt` or indexed past bounds.
        if !checkpoint.proof_rotations.is_empty()
            && checkpoint
                .verify_checkpoint_against_root(&root, Some(EpochId(active_epoch)), None)
                .is_err()
        {
            checkpoint.proof_rotations.clear();
        }
        let new_chain = ReleaseAuthorityChain::try_from_sealed_checkpoint(
            checkpoint.clone(),
            &root,
            seal_header,
            seal_cert,
            chain_domain,
            committee,
        )
        .map_err(|why| {
            format!("SECURITY ALERT: refused sealed release authority checkpoint: {why}")
        })?;
        let seal_id = PreSunsetAnchor::seal_header_id(chain_domain, seal_header);
        self.note_trusted_seal_checkpoint_digest(
            checkpoint.checkpoint_digest(),
            seal_id,
            seal_header.epoch.0,
        );
        self.install_verified_checkpoint_chain(new_chain, &checkpoint, active_epoch, None)
    }

    /// Enforces strict prefix continuity (`EX-07`) BEFORE installing an incoming verified
    /// [`ReleaseAuthorityCheckpoint`]: `self.chain` MUST be an exact prefix of `checkpoint` (or
    /// `checkpoint` an exact prefix of `self.chain`), rejecting any competing branch signed by a
    /// compromised retired founder `K0` or retired multisig `M_k` with `RotationRefused::Conflict`.
    pub(crate) fn verify_checkpoint_prefix_continuity(
        &self,
        checkpoint: &ReleaseAuthorityCheckpoint,
    ) -> Result<(), String> {
        const CONFLICT_ERR: &str = "SECURITY ALERT: conflicting release authority checkpoint fork (RotationRefused::Conflict)";

        if checkpoint.root != *self.chain.root() {
            return Err(CONFLICT_ERR.to_owned());
        }
        let cur_total = self.chain.total_rotations();
        if cur_total == 0 {
            return Ok(());
        }
        let cur_compacted = self.chain.compacted_rotations();
        let ck_total = checkpoint.compacted_rotations;
        let cur_ck = self.chain.checkpoint();

        let root_fp = authority_fingerprint_via_protocol(self.chain.root())
            .ok_or_else(|| CONFLICT_ERR.to_owned())?;
        let head_fp = authority_fingerprint_via_protocol(self.chain.head())
            .ok_or_else(|| CONFLICT_ERR.to_owned())?;

        // 1. Build rotation-indexed chronological FIFO authority fingerprints for `self.chain`
        //    and `checkpoint` (`CR-07`), verifying exact equality at every overlapping index.
        let mut self_fps: BTreeMap<u64, Hash32> = BTreeMap::new();
        self_fps.insert(0, root_fp);
        if let Some(tail) = cur_ck.seen_authority_hashes.get(1..)
            && !tail.is_empty()
        {
            let tail_len = tail.len() as u64;
            if tail_len > cur_compacted {
                return Err(CONFLICT_ERR.to_owned());
            }
            let start_idx = cur_compacted - tail_len + 1;
            for (offset, &fp) in tail.iter().enumerate() {
                self_fps.insert(start_idx + offset as u64, fp);
            }
        }
        for (offset, rot) in self.chain.rotations().iter().enumerate() {
            let next = rot
                .next_authority()
                .ok_or_else(|| CONFLICT_ERR.to_owned())?;
            let fp =
                authority_fingerprint_via_protocol(&next).ok_or_else(|| CONFLICT_ERR.to_owned())?;
            self_fps.insert(cur_compacted + 1 + offset as u64, fp);
        }

        if checkpoint.seen_authority_hashes.first() != Some(&root_fp) {
            return Err(CONFLICT_ERR.to_owned());
        }
        let mut ck_fps: BTreeMap<u64, Hash32> = BTreeMap::new();
        ck_fps.insert(0, root_fp);
        if let Some(tail) = checkpoint.seen_authority_hashes.get(1..)
            && !tail.is_empty()
        {
            let tail_len = tail.len() as u64;
            if tail_len > ck_total {
                return Err(CONFLICT_ERR.to_owned());
            }
            let start_idx = ck_total - tail_len + 1;
            for (offset, &fp) in tail.iter().enumerate() {
                ck_fps.insert(start_idx + offset as u64, fp);
            }
        }

        for (&rot_idx, &self_fp) in &self_fps {
            if let Some(&ck_fp) = ck_fps.get(&rot_idx)
                && ck_fp != self_fp
            {
                return Err(CONFLICT_ERR.to_owned());
            }
        }

        // Whenever `self.chain.head()` lies inside `checkpoint`'s retained FIFO window, `checkpoint`
        // MUST contain `*self.chain.head()` at exact rotation index `cur_total`!
        if ck_total >= cur_total
            && ck_total.saturating_sub(cur_total) < MAX_RELEASE_POLICY_REPLAY_ROTATIONS as u64
            && ck_fps.get(&cur_total) != Some(&head_fp)
        {
            return Err(CONFLICT_ERR.to_owned());
        }

        // Whenever `checkpoint` stops at or before `self.chain`'s head, its `checkpoint_authority`
        // MUST match `self.chain`'s exact authority at step `ck_total`!
        if ck_total <= cur_total && ck_total >= cur_compacted {
            let delta =
                usize::try_from(ck_total - cur_compacted).map_err(|_| CONFLICT_ERR.to_owned())?;
            let expected_auth = if delta == 0 {
                cur_ck.checkpoint_authority
            } else {
                self.chain
                    .rotations()
                    .get(delta - 1)
                    .and_then(ReleasePolicyRotation::next_authority)
                    .ok_or_else(|| CONFLICT_ERR.to_owned())?
            };
            if checkpoint.checkpoint_authority != expected_auth {
                return Err(CONFLICT_ERR.to_owned());
            }
        }

        // 2. For unpruned checkpoints carrying `proof_rotations`, require exact total length
        //    (`proof_rotations.len() == ck_total`, rejecting partial arrays) and enforce exact
        //    rotation-by-rotation prefix equality using strictly safe `.get(...)` indexing (`RB1-H1`).
        if !checkpoint.proof_rotations.is_empty() {
            let expected_len = usize::try_from(ck_total).unwrap_or(usize::MAX);
            if checkpoint.proof_rotations.len() != expected_len {
                return Err(CONFLICT_ERR.to_owned());
            }
            let overlap =
                usize::try_from(cur_total.min(ck_total)).map_err(|_| CONFLICT_ERR.to_owned())?;
            if !cur_ck.proof_rotations.is_empty() {
                let comp_overlap = overlap.min(cur_ck.proof_rotations.len());
                let ck_prefix = checkpoint
                    .proof_rotations
                    .get(..comp_overlap)
                    .ok_or_else(|| CONFLICT_ERR.to_owned())?;
                let cur_prefix = cur_ck
                    .proof_rotations
                    .get(..comp_overlap)
                    .ok_or_else(|| CONFLICT_ERR.to_owned())?;
                if ck_prefix != cur_prefix {
                    return Err(CONFLICT_ERR.to_owned());
                }
            }
            if (overlap as u64) > cur_compacted {
                let c = usize::try_from(cur_compacted).map_err(|_| CONFLICT_ERR.to_owned())?;
                let active_overlap = overlap
                    .checked_sub(c)
                    .ok_or_else(|| CONFLICT_ERR.to_owned())?;
                let ck_active = checkpoint
                    .proof_rotations
                    .get(c..overlap)
                    .ok_or_else(|| CONFLICT_ERR.to_owned())?;
                let cur_active = self
                    .chain
                    .rotations()
                    .get(..active_overlap)
                    .ok_or_else(|| CONFLICT_ERR.to_owned())?;
                if ck_active != cur_active {
                    return Err(CONFLICT_ERR.to_owned());
                }
            }
            if ck_total > cur_total {
                let n = usize::try_from(cur_total).map_err(|_| CONFLICT_ERR.to_owned())?;
                let prev_rot = n
                    .checked_sub(1)
                    .and_then(|idx| checkpoint.proof_rotations.get(idx))
                    .ok_or_else(|| CONFLICT_ERR.to_owned())?;
                let next_rot = checkpoint
                    .proof_rotations
                    .get(n)
                    .ok_or_else(|| CONFLICT_ERR.to_owned())?;
                if prev_rot.next_authority() != Some(*self.chain.head())
                    || next_rot.previous != *self.chain.head()
                {
                    return Err(CONFLICT_ERR.to_owned());
                }
            }
        }

        Ok(())
    }

    fn install_verified_checkpoint_chain(
        &mut self,
        mut new_chain: ReleaseAuthorityChain,
        checkpoint: &ReleaseAuthorityCheckpoint,
        active_epoch: u64,
        pre_sunset_anchor: Option<(&PreSunsetAnchor, &ChainDomain, &QuorumCommittee)>,
    ) -> Result<bool, String> {
        const CONFLICT_ERR: &str = "SECURITY ALERT: conflicting release authority checkpoint fork (RotationRefused::Conflict)";

        // `EX-07`: Verify strict prefix continuity BEFORE replaying or installing `new_chain` so
        // a compromised retired founder `K0` or retired multisig `M_k` can NEVER fork from an
        // earlier rotation and overwrite `self.chain` with a competing longer branch!
        self.verify_checkpoint_prefix_continuity(checkpoint)?;

        let prev_total_rotations = self.chain.total_rotations();
        let prev_compacted_rotations = self.chain.compacted_rotations();
        if new_chain.compacted_rotations() < prev_compacted_rotations {
            return Err(
                "SECURITY ALERT: refused stale release authority checkpoint rollback".to_owned(),
            );
        }

        // Replay any already-verified trailing active rotations from `self.chain` that lie after
        // `checkpoint.compacted_rotations` so accepting a prefix compaction never discards newer
        // verified steps; fail closed with `Conflict` if any trailing rotation diverges!
        if checkpoint.compacted_rotations < prev_total_rotations {
            let delta = usize::try_from(checkpoint.compacted_rotations - prev_compacted_rotations)
                .map_err(|_| CONFLICT_ERR.to_owned())?;
            let trailing = self
                .chain
                .rotations()
                .get(delta..)
                .ok_or_else(|| CONFLICT_ERR.to_owned())?;
            for rot in trailing {
                if new_chain
                    .extend_with_anchor(rot.clone(), active_epoch, pre_sunset_anchor)
                    .is_err()
                {
                    return Err(CONFLICT_ERR.to_owned());
                }
            }
        }

        if new_chain.total_rotations() < prev_total_rotations
            || new_chain.compacted_rotations() < prev_compacted_rotations
        {
            return Err(
                "SECURITY ALERT: refused stale release authority checkpoint rollback".to_owned(),
            );
        }

        // At equal rotation height, `new_chain` MUST have the exact same head and cumulative
        // SHAKE256 `policy_chain_hash()` as `self.chain`; any divergence is a fork conflict!
        if new_chain.total_rotations() == prev_total_rotations
            && (*new_chain.head() != *self.chain.head()
                || new_chain.policy_chain_hash() != self.chain.policy_chain_hash())
        {
            return Err(CONFLICT_ERR.to_owned());
        }

        let current_ck = self.chain.checkpoint();
        let unchanged = new_chain.total_rotations() == prev_total_rotations
            && *new_chain.head() == *self.chain.head()
            && new_chain.policy_chain_hash() == self.chain.policy_chain_hash()
            && new_chain.compacted_rotations() == prev_compacted_rotations
            && new_chain.checkpoint().anchor_seal_hash == current_ck.anchor_seal_hash
            && new_chain.seal_anchor_epoch() == self.chain.seal_anchor_epoch();
        if unchanged {
            return Ok(false);
        }

        let dir = self.releases_dir();
        fs::create_dir_all(&dir).map_err(|err| {
            format!("failed to create releases dir for authority checkpoint: {err}")
        })?;
        let chain_path = dir.join(AUTHORITY_CHAIN_FILE);
        let prev_chain_text = self.chain.to_checkpointed_text();
        durable_write(&chain_path, &new_chain.to_checkpointed_text())
            .map_err(|err| format!("failed to persist release authority checkpoint: {err}"))?;

        // `EX-07` / `HI-29`: Only advance `last_custodian_activity_epoch` on verified monotonic
        // rotation progress (`new_chain.total_rotations() > prev_total_rotations`) with an epoch
        // bounded by `active_epoch`, never moving backwards and rolling back on disk write failure.
        if new_chain.total_rotations() > prev_total_rotations
            && let Some(ep) = checkpoint.last_compacted_epoch
            && ep <= active_epoch
            && let Err(err) = self.note_custodian_activity(ep, active_epoch)
        {
            let _ = durable_write(&chain_path, &prev_chain_text);
            return Err(format!(
                "failed to persist custodian activity epoch for authority checkpoint: {err}"
            ));
        }

        self.chain = new_chain;
        Ok(true)
    }

    /// Re-verifies and reloads `<data_dir>/releases/authority_chain.txt` at the current consensus
    /// epoch using an optional BFT-certified [`PreSunsetAnchor`] (required after Year 10 for any
    /// single-signer founder rotation, `P-C05`).
    pub fn reload_authority_chain_with_anchor(
        &mut self,
        pre_sunset_anchor: Option<(&PreSunsetAnchor, &ChainDomain, &QuorumCommittee)>,
    ) -> &ReleaseAuthority {
        let dir = self.releases_dir();
        let current_epoch = self.current_authority_eval_epoch();
        if let Err(err) = self.latch_custodian_sunset(current_epoch) {
            eprintln!("[self-update] warning: failed persisting custodian sunset state: {err}");
        }
        let chain_path = dir.join(AUTHORITY_CHAIN_FILE);
        if crate::binary_swap::ensure_not_symlink(&chain_path).is_ok()
            && let Ok(text) = fs::read_to_string(&chain_path)
        {
            let accepted_epochs =
                load_rotation_acceptance_epochs(&dir.join(AUTHORITY_CHAIN_EPOCHS_FILE));
            self.chain = rebuild_persisted_authority_chain(
                *self.chain.root(),
                &text,
                current_epoch,
                &accepted_epochs,
                pre_sunset_anchor,
            );
        }
        self.chain.head()
    }

    /// Reloads a persisted (possibly pruned) [`ReleaseAuthorityCheckpoint`] from
    /// `<data_dir>/releases/authority_chain.txt` by verifying it against a finalized on-chain
    /// [`SealHeader`] + [`SealCertificate`] committing to `checkpoint.checkpoint_digest()`, then
    /// replays any trailing post-checkpoint rotations (`P-C05`).
    pub fn reload_authority_chain_from_sealed_checkpoint(
        &mut self,
        seal_header: &SealHeader,
        seal_cert: &SealCertificate,
        chain_domain: &ChainDomain,
        committee: &QuorumCommittee,
    ) -> Result<&ReleaseAuthority, RotationRefused> {
        let dir = self.releases_dir();
        let chain_path = dir.join(AUTHORITY_CHAIN_FILE);
        if crate::binary_swap::ensure_not_symlink(&chain_path).is_err() {
            return Err(RotationRefused::UnverifiedCheckpoint);
        }
        let text =
            fs::read_to_string(&chain_path).map_err(|_| RotationRefused::UnverifiedCheckpoint)?;
        let mut segments = text.split("---\n");
        let first = segments
            .next()
            .ok_or(RotationRefused::UnverifiedCheckpoint)?;
        let ck = ReleaseAuthorityCheckpoint::from_text(first)
            .ok_or(RotationRefused::UnverifiedCheckpoint)?;
        let root = *self.chain.root();
        let mut chain = ReleaseAuthorityChain::try_from_sealed_checkpoint(
            ck,
            &root,
            seal_header,
            seal_cert,
            chain_domain,
            committee,
        )?;
        let current_epoch = self.current_authority_eval_epoch().max(seal_header.epoch.0);
        for seg in segments.take(MAX_RELEASE_POLICY_CHAIN) {
            let Some(rot) = ReleasePolicyRotation::from_text(seg) else {
                break;
            };
            if chain.extend(rot, current_epoch).is_err() {
                break;
            }
        }
        self.chain = chain;
        Ok(self.chain.head())
    }

    /// Takes a replacement release policy. It must hand over from the current authority and be
    /// signed by it; the keys must not have retired.
    pub fn ingest_policy_rotation(
        &mut self,
        text: &str,
        active_epoch: u64,
    ) -> Result<bool, String> {
        self.ingest_policy_rotation_with_anchor(text, active_epoch, None)
    }

    /// Like [`Self::ingest_policy_rotation`], accepting an optional BFT-certified
    /// [`PreSunsetAnchor`] when verifying a pre-sunset founder rotation at or after
    /// `FOUNDER_RELEASE_KEY_SUNSET_EPOCHS` (`P-C05`).
    pub fn ingest_policy_rotation_with_anchor(
        &mut self,
        text: &str,
        active_epoch: u64,
        pre_sunset_anchor: Option<(&PreSunsetAnchor, &ChainDomain, &QuorumCommittee)>,
    ) -> Result<bool, String> {
        if self.refuses_releases {
            return Err(REFUSING_RELEASES.to_owned());
        }
        if let Err(err) = self.latch_custodian_sunset(active_epoch) {
            return Err(format!(
                "failed persisting custodian sunset state at epoch {active_epoch}: {err}"
            ));
        }
        let rotation = ReleasePolicyRotation::from_text(text)
            .ok_or_else(|| "malformed release policy rotation".to_owned())?;
        let rot_digest = rotation.signing_digest();
        let accepted_epoch = rotation.rotation_epoch.unwrap_or(active_epoch);
        let mut staged = self.chain.clone();
        let added = staged
            .extend_with_anchor(rotation, active_epoch, pre_sunset_anchor)
            .map_err(|why| format!("SECURITY ALERT: refused release policy rotation: {why}"))?;
        if added {
            let dir = self.releases_dir();
            fs::create_dir_all(&dir).map_err(|err| {
                format!("failed to create releases dir for policy rotation: {err}")
            })?;
            let chain_path = dir.join(AUTHORITY_CHAIN_FILE);
            let prev_chain_text = self.chain.to_checkpointed_text();
            let bounded_accepted_epoch = accepted_epoch.min(active_epoch);
            persist_rotation_acceptance_epoch(
                &dir.join(AUTHORITY_CHAIN_EPOCHS_FILE),
                rot_digest,
                bounded_accepted_epoch,
            )
            .map_err(|err| format!("failed to persist rotation acceptance epoch: {err}"))?;
            durable_write(&chain_path, &staged.to_checkpointed_text())
                .map_err(|err| format!("failed to persist release authority chain: {err}"))?;
            if let Err(err) = self.note_custodian_activity(bounded_accepted_epoch, active_epoch) {
                let _ = durable_write(&chain_path, &prev_chain_text);
                return Err(format!(
                    "failed to persist custodian activity epoch for policy rotation: {err}"
                ));
            }
            self.chain = staged;
            eprintln!(
                "[self-update] release authority is now {}:{}",
                self.chain.head().classical_pubkey_hex(),
                self.chain.head().authority_key_hex()
            );
        }
        Ok(added)
    }

    fn signal_log_path(&self, digest: &Hash32) -> PathBuf {
        self.releases_dir()
            .join(SIGNALS_DIR)
            .join(format!("{}.log", digest.to_hex()))
    }

    /// Takes a miner's signal for a reproducible build. Counted only if the signer has compute
    /// in this node's window (populated by `on_epoch_sealed`, `on_epoch_sealed_with_tally`, or
    /// `on_epoch_sealed_from_shares`, `C-C04`). Signals are stored in one bounded compact log file
    /// per tracked digest (`releases/signals/<digest>.log`) rather than one file per signer
    /// (WAL Audit C-10).
    pub fn ingest_build_signal(&mut self, text: &str) -> Result<bool, String> {
        let signal = ReleaseBuildSignal::from_text(text)
            .ok_or_else(|| "malformed build signal".to_owned())?;
        let weights = self.active_miner_eligibility_weights();
        let prev_signals = self.signals.clone();
        let prev_signer_active = self.signer_active_signal.clone();
        let prev_persisted_counts = self.persisted_signal_counts.clone();
        let prev_compact = self.compact_compute_window.clone();
        let mut evicted = None;
        let added = self
            .signals
            .add(&signal, &weights, &mut evicted)
            .map_err(|why| format!("refused build signal: {why:?}"))?;
        let signals_dir = self.releases_dir().join(SIGNALS_DIR);
        if added {
            let digest = signal.signed_digest();
            let log_path = self.signal_log_path(&digest);
            let current_count = self
                .persisted_signal_counts
                .get(&digest)
                .copied()
                .unwrap_or(0);
            if current_count < MAX_SIGNERS_PER_RELEASE_DIGEST
                && let Err(err) = fs::create_dir_all(&signals_dir)
                    .and_then(|()| append_compact_signal(&log_path, &signal.to_text()))
            {
                self.signals = prev_signals;
                return Err(format!("failed to persist build signal: {err}"));
            }
            if let Some(gone) = evicted {
                self.persisted_signal_counts.remove(&gone);
                self.signer_active_signal
                    .retain(|_, (signed_digest, _)| *signed_digest != gone);
                let _ = fs::remove_file(signals_dir.join(format!("{}.log", gone.to_hex())));
                let _ = fs::remove_dir_all(signals_dir.join(gone.to_hex()));
            }
            self.signer_active_signal
                .insert(signal.signer_address(), (digest, signal.build_hash));
            if current_count < MAX_SIGNERS_PER_RELEASE_DIGEST {
                *self.persisted_signal_counts.entry(digest).or_insert(0) += 1;
            }
            if !self.has_external_compact_tallies
                && self.compute_window.last_epoch().is_some()
                && self.compute_window.last_epoch() == self.compact_compute_window.last_epoch()
            {
                self.compact_compute_window = CompactSealedComputeWindow::from_legacy_window(
                    &self.compute_window,
                    &self.signals,
                );
                if let Err(err) = self.save_compact_compute_window() {
                    self.signals = prev_signals;
                    self.signer_active_signal = prev_signer_active;
                    self.persisted_signal_counts = prev_persisted_counts;
                    self.compact_compute_window = prev_compact;
                    return Err(format!(
                        "failed to persist compact compute window after build signal: {err}"
                    ));
                }
            }
            self.refresh_backing(self.last_observed_compute_epoch().unwrap_or(0));
        } else if let Some(gone) = evicted {
            self.persisted_signal_counts.remove(&gone);
            self.signer_active_signal
                .retain(|_, (signed_digest, _)| *signed_digest != gone);
            let _ = fs::remove_file(signals_dir.join(format!("{}.log", gone.to_hex())));
            let _ = fs::remove_dir_all(signals_dir.join(gone.to_hex()));
        }
        Ok(added)
    }

    /// Irreversibly latches `custodian_sunset_epoch` once `active_epoch` reaches
    /// `last_custodian_activity_epoch + CUSTODIAN_INACTIVITY_SUNSET_EPOCHS` while in `Keyholders`
    /// phase, persisting it durably to `handover.txt` (`DA-C2-01`).
    pub(super) fn latch_custodian_sunset(&mut self, active_epoch: u64) -> io::Result<bool> {
        if self.custodian_sunset_epoch.is_some() {
            return Ok(true);
        }
        if self.phase != ReleaseAuthorityPhase::Keyholders {
            return Ok(false);
        }
        if let ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch,
        } = effective_release_phase(self.phase, active_epoch, self.last_custodian_activity_epoch)
        {
            self.custodian_sunset_epoch = Some(keys_retired_at_epoch);
            if let Err(err) = self.save_handover_state() {
                self.custodian_sunset_epoch = None;
                return Err(err);
            }
            return Ok(true);
        }
        Ok(false)
    }

    pub(super) fn note_custodian_activity(
        &mut self,
        activity_epoch: u64,
        active_epoch: u64,
    ) -> io::Result<()> {
        // `DA-C2-01` / `RC-CORE-1-01`: Evaluate release phase and latch custodian sunset strictly
        // at `active_epoch` (NEVER at a potentially backdated `activity_epoch`!). Once governance
        // has exited `Keyholders` (via ledger handover OR custodian inactivity sunset), custodian
        // activity can NEVER advance or revive keyholder authority.
        if self.effective_release_phase(active_epoch) != ReleaseAuthorityPhase::Keyholders {
            self.latch_custodian_sunset(active_epoch)?;
            return Ok(());
        }
        let bounded_epoch = activity_epoch.min(active_epoch);
        if bounded_epoch > self.last_custodian_activity_epoch {
            let prev = self.last_custodian_activity_epoch;
            self.last_custodian_activity_epoch = bounded_epoch;
            if let Err(err) = self.save_handover_state() {
                self.last_custodian_activity_epoch = prev;
                return Err(err);
            }
        }
        Ok(())
    }

    /// Records monotonic custodian activity from a newly seen, strictly newer keyholder-signed
    /// manifest (`build > current_build && build > highest_keyholder_build`) while governance is
    /// still in `Keyholders` phase, persisting both `highest_keyholder_build` and
    /// `last_custodian_activity_epoch` atomically to `handover.txt` (`DA-C2-01`).
    pub(super) fn note_keyholder_manifest_activity(
        &mut self,
        build: u64,
        epoch: u64,
    ) -> io::Result<()> {
        if self.effective_release_phase(epoch) != ReleaseAuthorityPhase::Keyholders {
            self.latch_custodian_sunset(epoch)?;
            return Ok(());
        }
        let prev_build = self.highest_keyholder_build;
        let prev_epoch = self.last_custodian_activity_epoch;
        let mut changed = false;
        if build > self.highest_keyholder_build {
            self.highest_keyholder_build = build;
            changed = true;
        }
        if epoch > self.last_custodian_activity_epoch {
            self.last_custodian_activity_epoch = epoch;
            changed = true;
        }
        if changed && let Err(err) = self.save_handover_state() {
            self.highest_keyholder_build = prev_build;
            self.last_custodian_activity_epoch = prev_epoch;
            return Err(err);
        }
        Ok(())
    }

    /// Whether `manifest` is authorized for ingestion/staging at `epoch` AND conforms to the
    /// **Frozen Mainnet Protocol Invariant** (`check_frozen_mainnet_release`) on Mainnet.
    ///
    /// Accepts:
    /// 1. While in `ReleaseAuthorityPhase::Keyholders` (strictly pre-handover and pre-sunset,
    ///    `DA-C2-01`), a manifest carrying valid keyholder signatures under the active (non-sunset)
    ///    release authority (including agile `SLH-DSA-256s` and threshold multisig policies); OR
    /// 2. In keyholder-free Phase 2 (`ReleaseAuthorityPhase::Network`, or once
    ///    [`xcr_release::CUSTODIAN_INACTIVITY_SUNSET_EPOCHS`] automatically sunsets silent
    ///    custodians, `[S3-03]`), ANY structurally valid manifest (including
    ///    [`NodeReleaseManifest::unsigned`]) whose reproducible build hash is backed by `>= 85%`
    ///    of the full sealed compute window.
    pub(super) fn release_authorized(&self, manifest: &NodeReleaseManifest, epoch: u64) -> bool {
        if !manifest.is_structurally_valid() {
            return false;
        }
        let canonical_rules = RuleSchedule::for_network(self.safeguards.network);
        if check_frozen_mainnet_release(self.safeguards.network, manifest, &canonical_rules, None)
            .is_err()
        {
            return false;
        }
        let effective = self.effective_release_phase(epoch);
        let authority = self.chain.head();
        let keyholder_ok = effective == ReleaseAuthorityPhase::Keyholders
            && (self.safeguards.network != NetworkProfile::Mainnet || authority.is_mainnet_ready())
            && manifest.has_keyholder_signatures()
            && manifest.verify_signatures(authority)
            && verify_release_authority_at_epoch(
                epoch,
                manifest,
                authority,
                ReleaseAuthorityPhase::Keyholders,
                None,
            );
        if keyholder_ok {
            return true;
        }
        matches!(effective, ReleaseAuthorityPhase::Network { .. })
            && self.build_backed(&manifest.reproducible_build_hash())
    }

    /// Initializes a verified [`SwarmChunkAssembler`] for `manifest` and `target`: uses
    /// [`SwarmChunkAssembler::from_node_manifest`] for keyholder-signed manifests (including
    /// `SLH-DSA-256s` and threshold policies) while in `Keyholders` phase and falls back to
    /// [`SwarmChunkAssembler::from_installable_node_manifest`] for keyholder-free Phase-2
    /// `NodeReleaseManifest::unsigned(...)` releases backed by `>= 85%` sealed PoNC compute
    /// (`[S3-03]`, `DA-C2-01`).
    pub(super) fn new_chunk_assembler_for(
        &self,
        manifest: &NodeReleaseManifest,
        target: PlatformTarget,
        active_epoch: u64,
    ) -> Result<SwarmChunkAssembler, ChunkAssemblyError> {
        if self.effective_release_phase(active_epoch) == ReleaseAuthorityPhase::Keyholders
            && let Ok(asm) =
                SwarmChunkAssembler::from_node_manifest(manifest, self.chain.head(), target)
        {
            return Ok(asm);
        }
        let rules = RuleSchedule::for_network(self.safeguards.network);
        let staging_rules = ReleaseHandoverRules {
            window_epochs: self.handover_rules.window_epochs,
            grace_epochs: 0,
        };
        let build_hash = manifest.reproducible_build_hash();
        let ctx = ReleaseInstallContext {
            network: self.safeguards.network,
            current_epoch: EpochId(active_epoch),
            authority: self.chain.head(),
            phase: self.protocol_install_phase(active_epoch),
            handover_rules: staging_rules,
            compute_window: &self.compute_window,
            signals: &self.signals,
            backed_since_epoch: Some(EpochId(active_epoch)),
            current_rules: &rules,
            candidate_rules: None,
            candidate_rule_entries: None,
            last_authority_activity_epoch: Some(EpochId(self.last_custodian_activity_epoch)),
            compact_compute_window: self.compact_window_for_install(&build_hash),
        };
        SwarmChunkAssembler::from_installable_node_manifest(manifest, &ctx, target)
    }

    /// Evaluates the single authoritative protocol installability gate
    /// ([`verify_release_installable`]) for `manifest` at `epoch` under `rules` (WAL Audit C-9,
    /// Boundary Audit P2.4, Stress Audit `[S3-03]` & `[S3-04]`).
    ///
    /// - Enforces Mainnet pinned authority (Phase 1) + Frozen Mainnet Protocol Invariant
    ///   (`protocol_version == rules.max_known_version()` and immutable `RuleSchedule` with zero
    ///   `PauseModule`).
    /// - Threads `last_authority_activity_epoch` so [`xcr_release::CUSTODIAN_INACTIVITY_SUNSET_EPOCHS`]
    ///   automatically transitions into keyholder-free Phase 2 if custodians go silent for 5 years.
    /// - Threads [`CompactSealedComputeWindow`] so 1B+ miners reach `>= 85%` Phase-2 supermajority
    ///   in `< 2 MiB` with zero 16,384 signer cap and top-K anti-censorship eviction.
    pub fn check_release_installable(
        &self,
        manifest: &NodeReleaseManifest,
        epoch: u64,
        rules: &RuleSchedule,
    ) -> Result<ReleaseInstallVerdict, ReleaseInstallRefused> {
        let build_hash = manifest.reproducible_build_hash();
        let ctx = ReleaseInstallContext {
            network: self.safeguards.network,
            current_epoch: EpochId(epoch),
            authority: self.chain.head(),
            phase: self.protocol_install_phase(epoch),
            handover_rules: self.handover_rules,
            compute_window: &self.compute_window,
            signals: &self.signals,
            backed_since_epoch: self.backed_since.get(&build_hash).copied().map(EpochId),
            current_rules: rules,
            candidate_rules: None,
            candidate_rule_entries: None,
            last_authority_activity_epoch: Some(EpochId(self.last_custodian_activity_epoch)),
            compact_compute_window: self.compact_window_for_install(&build_hash),
        };
        let mut verdict = verify_release_installable(manifest, &ctx)?;
        if self.custodian_sunset_epoch.is_some() && !verdict.custodian_inactivity_sunset_triggered {
            if verdict.emergency_unanimous_grace {
                let Some(since) = ctx.backed_since_epoch else {
                    return Err(ReleaseInstallRefused::GracePeriodNotElapsed);
                };
                let Some(ready_epoch) = since.0.checked_add(self.handover_rules.grace_epochs)
                else {
                    return Err(ReleaseInstallRefused::GracePeriodNotElapsed);
                };
                if epoch < ready_epoch {
                    return Err(ReleaseInstallRefused::GracePeriodNotElapsed);
                }
                verdict.emergency_unanimous_grace = false;
                verdict.required_grace_epochs = self.handover_rules.grace_epochs;
            }
            verdict.custodian_inactivity_sunset_triggered = true;
        }
        Ok(verdict)
    }

    /// Boolean convenience wrapper around [`Self::check_release_installable`].
    pub(super) fn release_installable(
        &self,
        manifest: &NodeReleaseManifest,
        epoch: u64,
        rules: &RuleSchedule,
    ) -> bool {
        self.check_release_installable(manifest, epoch, rules)
            .is_ok()
    }

    /// 85% of the window's compute signalled for `build_hash`, measured over a whole window.
    fn build_backed(&self, build_hash: &Hash32) -> bool {
        if self.compact_compute_window.covers_full_window()
            && self.compact_compute_window.is_backed(build_hash)
        {
            return true;
        }
        self.compute_window.covers_full_window()
            && self.compute_window.total_weight()
                >= self.compact_compute_window.total_physical_ponc_work()
            && self.signals.is_backed(
                build_hash,
                &self.compute_window.weights(),
                self.compute_window.total_weight(),
            )
    }

    /// Retires the release keys, for good, if the ledger recorded the handover
    /// (`ledger_retired_at`). The ledger never un-records it, and a `None` here never brings the
    /// keys back.
    pub fn adopt_ledger_handover(&mut self, ledger_retired_at: Option<u64>) {
        let Some(epoch) = ledger_retired_at else {
            return;
        };
        if self.phase != ReleaseAuthorityPhase::Keyholders {
            return;
        }
        self.phase = ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch: epoch,
        };
        eprintln!(
            "[self-update] the ledger recorded the Phase 2 thresholds at epoch {epoch}: releases now require >= 85% sealed compute supermajority (keyholder-free Phase 2 enabled)"
        );
        if let Err(err) = self.save_handover_state() {
            eprintln!("[self-update] warning: failed persisting Phase 2 handover state: {err}");
        }
        self.refresh_backing(self.last_observed_compute_epoch().unwrap_or(epoch));
    }

    /// Records one sealed epoch's compact aggregated PoNC-work release-signal tally directly into
    /// [`CompactSealedComputeWindow`] (`[S3-04]`, zero 16,384 signer cap, `< 2 MiB` on disk even
    /// at 1B miners), while ALSO populating active miner eligibility in `compute_window` and
    /// crediting verified off-chain `ReleaseBuildSignal`s whenever `tally.author_works` is
    /// present (`C-C04`).
    ///
    /// Safe to invoke either standalone (or via [`Self::on_epoch_sealed_with_tally`]) OR right
    /// alongside [`Self::on_epoch_sealed`] for the same epoch.
    pub fn record_sealed_epoch_work_tally(&mut self, tally: EpochReleaseWorkTally) -> bool {
        let explicit_digests = !tally.top_release_digests.is_empty();
        self.record_sealed_epoch_work_tally_inner(tally, explicit_digests, true)
    }

    pub(super) fn record_sealed_epoch_work_tally_inner(
        &mut self,
        mut tally: EpochReleaseWorkTally,
        explicit_digests: bool,
        merge_offchain_signals: bool,
    ) -> bool {
        let epoch = tally.epoch;
        if let Err(err) = self.latch_custodian_sunset(epoch) {
            eprintln!("[self-update] warning: failed persisting custodian sunset state: {err}");
        }
        if let Some((legacy_ep, prev_compact)) = self.compact_before_last_legacy.take()
            && legacy_ep == epoch
        {
            self.compact_compute_window = prev_compact;
        }
        if self
            .compact_compute_window
            .last_epoch()
            .is_some_and(|last| epoch <= last)
        {
            return false;
        }
        self.prefer_work_tallies = true;

        // `C-C04` + `RB2-L04`: Whenever per-author work tallies are present, ALWAYS populate
        // `compute_window` so off-chain `ingest_build_signal` never rejects active miners with
        // `NotAComputeNode`. When merging off-chain `ReleaseBuildSignal`s into an epoch's compact
        // tally, strictly bound credited work by unallocated epoch physical PoNC work
        // (`total_epoch_physical_ponc_work - sum(top_release_digests)`) so a single miner can
        // NEVER count its weight toward two distinct release digests in the same epoch!
        if !tally.author_works.is_empty() {
            let bucket_before = self.compute_window.open_bucket();
            let observed_legacy = self.compute_window.observe_seal(
                epoch,
                tally
                    .author_works
                    .iter()
                    .map(|&(author, w)| (author, u64::try_from(w).unwrap_or(u64::MAX))),
            );
            if observed_legacy
                && let Err(err) = self.persist_legacy_compute_window_if_small(bucket_before)
            {
                eprintln!("[self-update] warning: failed persisting legacy compute window: {err}");
            }
            if merge_offchain_signals && !self.signer_active_signal.is_empty() {
                let mut merged_digests: BTreeMap<Hash32, u128> =
                    tally.top_release_digests.iter().copied().collect();
                let mut offchain_by_build: BTreeMap<Hash32, u128> = BTreeMap::new();
                for &(author, w) in &tally.author_works {
                    if w == 0 {
                        continue;
                    }
                    if let Some(&(_, build_hash)) = self.signer_active_signal.get(&author)
                        && build_hash != Hash32::ZERO
                    {
                        let entry = offchain_by_build.entry(build_hash).or_default();
                        *entry = entry.saturating_add(w);
                    }
                }
                let max_work = tally.total_epoch_physical_ponc_work;
                let explicit_total: u128 = merged_digests
                    .values()
                    .copied()
                    .fold(0u128, u128::saturating_add);
                let mut remaining_unallocated = max_work.saturating_sub(explicit_total);
                for (build_hash, offchain_w) in offchain_by_build {
                    if remaining_unallocated == 0 {
                        break;
                    }
                    let current = merged_digests.get(&build_hash).copied().unwrap_or(0);
                    let clamped_target = offchain_w.min(max_work);
                    let additional = clamped_target
                        .saturating_sub(current)
                        .min(remaining_unallocated);
                    if additional > 0 {
                        merged_digests.insert(build_hash, current.saturating_add(additional));
                        remaining_unallocated = remaining_unallocated.saturating_sub(additional);
                    }
                }
                let digests_vec: Vec<(Hash32, u128)> = merged_digests.into_iter().collect();
                tally = EpochReleaseWorkTally::with_author_works(
                    epoch,
                    tally.total_epoch_physical_ponc_work,
                    tally.author_works,
                    tally.author_overflow_error,
                    digests_vec,
                );
            }
        }

        let is_external = explicit_digests
            || (tally.author_works.is_empty() && tally.total_epoch_physical_ponc_work > 0)
            || tally.author_overflow_error > 0;
        if is_external {
            self.has_external_compact_tallies = true;
        }

        if !self.compact_compute_window.observe_epoch(tally) {
            return false;
        }
        if let Err(err) = self.save_compact_compute_window() {
            eprintln!("[self-update] warning: failed persisting compact compute window: {err}");
        }
        self.refresh_backing(epoch);
        true
    }

    fn persist_legacy_compute_window_if_small(&self, bucket_before: Option<u64>) -> io::Result<()> {
        // Preserve legacy text persistence only while miner cardinality is small so large fleets
        // never hit `MAX_COMPUTE_WINDOW_TEXT_BYTES` restart self-wipes (`[S3-04]`).
        if self.compute_window.weights().len() <= MAX_LEGACY_COMPUTE_WINDOW_PERSIST_MINERS {
            let dir = self.releases_dir();
            fs::create_dir_all(&dir)?;
            if self.compute_window.open_bucket() != bucket_before {
                durable_write(
                    &dir.join(COMPUTE_WINDOW_FILE),
                    &self.compute_window.closed_buckets_text(),
                )?;
            }
            durable_write(
                &dir.join(COMPUTE_WINDOW_OPEN_FILE),
                &self.compute_window.open_bucket_text(),
            )?;
        }
        Ok(())
    }

    /// Adds a sealed epoch to the compute window, takes the handover if the ledger recorded it,
    /// and after that updates which builds are backed.
    pub(super) fn observe_sealed_compute(
        &mut self,
        epoch: u64,
        shares: &[(Address, u64)],
        ledger_retired_at: Option<u64>,
    ) {
        self.adopt_ledger_handover(ledger_retired_at);
        if self.prefer_work_tallies {
            return;
        }
        let bucket_before = self.compute_window.open_bucket();
        if !self
            .compute_window
            .observe_seal(epoch, shares.iter().copied())
        {
            return;
        }
        self.compact_before_last_legacy = Some((epoch, self.compact_compute_window.clone()));
        let tally = EpochReleaseWorkTally::from_epoch_shares(
            epoch,
            shares
                .iter()
                .map(|&(author, weight)| (author, weight, None)),
        );
        let _ = self.compact_compute_window.observe_epoch(tally);
        if !self.signals.build_hashes().is_empty() {
            self.compact_compute_window =
                CompactSealedComputeWindow::from_legacy_window(&self.compute_window, &self.signals);
        }
        if let Err(err) = self.save_compact_compute_window() {
            eprintln!("[self-update] warning: failed persisting compact compute window: {err}");
        }
        if let Err(err) = self.persist_legacy_compute_window_if_small(bucket_before) {
            eprintln!("[self-update] warning: failed persisting legacy compute window: {err}");
        }
        self.refresh_backing(epoch);
    }

    /// Notes when each build first reached 85%, in both phases. Forgets builds that fell
    /// below it, so their grace period starts again.
    fn refresh_backing(&mut self, epoch: u64) {
        let before = self.backed_since.clone();
        let mut candidates: BTreeSet<Hash32> = self
            .compact_compute_window
            .tracked_digests()
            .into_iter()
            .map(|(d, _)| d)
            .collect();
        candidates.extend(self.signals.build_hashes());
        let backed: BTreeSet<Hash32> = candidates
            .into_iter()
            .filter(|b| self.build_backed(b))
            .collect();
        self.backed_since.retain(|b, _| backed.contains(b));
        for b in &backed {
            self.backed_since.entry(*b).or_insert(epoch);
        }
        if self.backed_since != before
            && let Err(err) = self.save_handover_state()
        {
            eprintln!("[self-update] warning: failed persisting handover backing state: {err}");
        }
    }

    /// Drops stale `backed_since` entries after reload (WAL Audit M-2):
    /// - If no compute window exists on disk, no build can claim prior backing.
    /// - Entries dated past the window's `last_epoch()` are impossible/stale.
    /// - When the window is full, any build not currently backed is pruned.
    fn prune_stale_backed_since(&mut self, persist_changes: bool) {
        let before = self.backed_since.clone();
        match self.last_observed_compute_epoch() {
            None => self.backed_since.clear(),
            Some(last_epoch) => {
                self.backed_since.retain(|_, since| *since <= last_epoch);
                if self.compact_compute_window.covers_full_window()
                    || self.compute_window.covers_full_window()
                {
                    let backed: BTreeSet<Hash32> = self
                        .backed_since
                        .keys()
                        .copied()
                        .filter(|b| self.build_backed(b))
                        .collect();
                    self.backed_since.retain(|b, _| backed.contains(b));
                }
            }
        }
        if persist_changes
            && self.backed_since != before
            && let Err(err) = self.save_handover_state()
        {
            eprintln!("[self-update] warning: failed persisting pruned handover state: {err}");
        }
    }

    fn save_handover_state(&self) -> io::Result<()> {
        let mut text = String::new();
        if let ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch,
        } = self.phase
        {
            text.push_str(&format!("keys_retired_at_epoch={keys_retired_at_epoch}\n"));
        }
        if let Some(sunset_epoch) = self.custodian_sunset_epoch {
            text.push_str(&format!("custodian_sunset_epoch={sunset_epoch}\n"));
        }
        if self.last_custodian_activity_epoch > 0 {
            text.push_str(&format!(
                "last_custodian_activity_epoch={}\n",
                self.last_custodian_activity_epoch
            ));
        }
        if self.highest_keyholder_build > 0 {
            text.push_str(&format!(
                "highest_keyholder_build={}\n",
                self.highest_keyholder_build
            ));
        }
        for (b, since) in &self.backed_since {
            text.push_str(&format!("backed={} {since}\n", b.to_hex()));
        }
        let path = self.releases_dir().join(HANDOVER_FILE);
        if text.is_empty() {
            // WAL Audit M-2: Remove stale `handover.txt` when all entries clear so old `backed=`
            // lines cannot resurrect on restart.
            if crate::binary_swap::ensure_not_symlink(&path).is_ok() {
                match fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
            return Ok(());
        }
        let dir = self.releases_dir();
        fs::create_dir_all(&dir)?;
        durable_write(&path, &text)
    }

    /// Reads the handover state, compute window, signals, and replacement-policy chain from
    /// `<data_dir>/releases`. Rebuilds `self.chain` AFTER loading epoch state (WAL Audit C-9,
    /// M-2, `P-C05`). Once the handover file names an epoch (or contains unrecognized content),
    /// the keys stay retired (fail-closed to Phase 2).
    pub(super) fn load_release_authority_state(&mut self) {
        self.load_release_authority_state_with_anchor(None);
    }

    pub(super) fn load_release_authority_state_with_anchor(
        &mut self,
        pre_sunset_anchor: Option<(&PreSunsetAnchor, &ChainDomain, &QuorumCommittee)>,
    ) {
        let dir = self.releases_dir();
        self.backed_since.clear();
        self.last_custodian_activity_epoch = 0;
        self.highest_keyholder_build = 0;
        self.custodian_sunset_epoch = None;

        let handover_path = dir.join(HANDOVER_FILE);
        if crate::binary_swap::ensure_not_symlink(&handover_path).is_ok()
            && let Ok(text) = fs::read_to_string(&handover_path)
        {
            let mut saw_phase_marker = false;
            for line in text.lines() {
                if let Some(v) = line.strip_prefix("keys_retired_at_epoch=") {
                    saw_phase_marker = true;
                    // A damaged epoch still means the keys retired: never back to Phase 1.
                    self.phase = ReleaseAuthorityPhase::Network {
                        keys_retired_at_epoch: v.trim().parse().unwrap_or(0),
                    };
                } else if let Some(v) = line.strip_prefix("custodian_sunset_epoch=") {
                    saw_phase_marker = true;
                    // A damaged sunset epoch still latches sunset irreversibly (fail-closed,
                    // never back to `Keyholders`, `DA-C2-01`).
                    let ep = v.trim().parse::<u64>().unwrap_or(0);
                    self.custodian_sunset_epoch = Some(match self.custodian_sunset_epoch {
                        Some(prev) => prev.min(ep),
                        None => ep,
                    });
                } else if let Some(v) = line.strip_prefix("last_custodian_activity_epoch=") {
                    if let Ok(ep) = v.trim().parse::<u64>() {
                        self.last_custodian_activity_epoch =
                            self.last_custodian_activity_epoch.max(ep);
                    }
                } else if let Some(v) = line.strip_prefix("highest_keyholder_build=") {
                    if let Ok(b) = v.trim().parse::<u64>() {
                        self.highest_keyholder_build = self.highest_keyholder_build.max(b);
                    }
                } else if let Some((b, since)) =
                    line.strip_prefix("backed=").and_then(|v| v.split_once(' '))
                    && let (Some(b), Ok(since)) =
                        (xcr_release::decode_hex_32(b), since.trim().parse::<u64>())
                {
                    self.backed_since.insert(Hash32(b), since);
                }
            }
            if self.phase == ReleaseAuthorityPhase::Keyholders
                && self.custodian_sunset_epoch.is_none()
                && !saw_phase_marker
                && !text.trim().is_empty()
                && !text.lines().all(|l| {
                    l.trim().is_empty()
                        || l.starts_with("last_custodian_activity_epoch=")
                        || l.starts_with("highest_keyholder_build=")
                        || l.starts_with("custodian_sunset_epoch=")
                        || l.starts_with("backed=")
                })
            {
                self.phase = ReleaseAuthorityPhase::Network {
                    keys_retired_at_epoch: 0,
                };
            }
        }

        let (legacy_window, legacy_mismatch) = self.load_compute_window();
        self.compute_window = legacy_window;
        let (compact_window, loaded_from_compact, compact_mismatch) =
            if self.compute_window.last_epoch().is_some() {
                self.reload_signals();
                self.load_compact_compute_window()
            } else {
                let loaded = self.load_compact_compute_window();
                self.compact_compute_window = loaded.0;
                self.reload_signals();
                (
                    std::mem::replace(
                        &mut self.compact_compute_window,
                        CompactSealedComputeWindow::new(self.handover_rules.window_epochs.max(1)),
                    ),
                    loaded.1,
                    loaded.2,
                )
            };
        self.compact_compute_window = compact_window;
        self.prefer_work_tallies =
            loaded_from_compact && self.compute_window.last_epoch().is_none();
        let signal_hashes = self.signals.build_hashes();
        let has_in_share_compact_digests = self
            .compact_compute_window
            .tracked_digests()
            .iter()
            .any(|(d, w)| *w > 0 && !signal_hashes.contains(d));
        self.has_external_compact_tallies = loaded_from_compact
            && (self.compute_window.last_epoch().is_none()
                || self.compact_compute_window.total_physical_ponc_work()
                    > self.compute_window.total_weight()
                || has_in_share_compact_digests);
        self.compact_before_last_legacy = None;
        self.prune_stale_backed_since(!(legacy_mismatch || compact_mismatch));

        let current_epoch = self.current_authority_eval_epoch();
        if let Err(err) = self.latch_custodian_sunset(current_epoch) {
            eprintln!("[self-update] warning: failed persisting custodian sunset state: {err}");
        }

        let chain_path = dir.join(AUTHORITY_CHAIN_FILE);
        if crate::binary_swap::ensure_not_symlink(&chain_path).is_ok()
            && let Ok(text) = fs::read_to_string(&chain_path)
        {
            let accepted_epochs =
                load_rotation_acceptance_epochs(&dir.join(AUTHORITY_CHAIN_EPOCHS_FILE));
            self.chain = rebuild_persisted_authority_chain(
                *self.chain.root(),
                &text,
                current_epoch,
                &accepted_epochs,
                pre_sunset_anchor,
            );
        }
    }

    /// Counts the stored build signals again against the current compute window from the compact
    /// per-digest logs (`releases/signals/<digest>.log`, plus read-only legacy fallback for
    /// upgrades, strictly bounded to `MAX_TRACKED_RELEASE_BUILDS` digests and
    /// `MAX_SIGNERS_PER_RELEASE_DIGEST` records per digest).
    fn reload_signals(&mut self) {
        self.signals = ReleaseSignalTally::default();
        self.signer_active_signal.clear();
        self.persisted_signal_counts.clear();
        let weights = self.active_miner_eligibility_weights();
        let Ok(entries) = fs::read_dir(self.releases_dir().join(SIGNALS_DIR)) else {
            return;
        };
        let mut log_files: Vec<PathBuf> = Vec::new();
        let mut legacy_dirs: Vec<PathBuf> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.file_type().is_file()
                && path.extension().and_then(|e| e.to_str()) == Some("log")
            {
                log_files.push(path);
            } else if meta.file_type().is_dir() {
                legacy_dirs.push(path);
            }
        }
        log_files.sort();
        for log_path in log_files.into_iter().take(MAX_TRACKED_RELEASE_BUILDS) {
            if let Ok(records) = read_compact_signal_log(&log_path) {
                for text in records {
                    if let Some(signal) = ReleaseBuildSignal::from_text(&text) {
                        let digest = signal.signed_digest();
                        let mut evicted = None;
                        if self.signals.add(&signal, &weights, &mut evicted) == Ok(true) {
                            if let Some(gone) = evicted {
                                self.signer_active_signal.retain(|_, (d, _)| *d != gone);
                            }
                            self.signer_active_signal
                                .insert(signal.signer_address(), (digest, signal.build_hash));
                            *self.persisted_signal_counts.entry(digest).or_insert(0) += 1;
                        }
                    }
                }
            }
        }
        // Read-only bounded support for legacy per-file directories from older node builds.
        legacy_dirs.sort();
        for digest_dir in legacy_dirs.into_iter().take(MAX_TRACKED_RELEASE_BUILDS) {
            let Ok(files) = fs::read_dir(&digest_dir) else {
                continue;
            };
            for file in files.flatten().take(MAX_SIGNERS_PER_RELEASE_DIGEST) {
                let path = file.path();
                if crate::binary_swap::ensure_not_symlink(&path).is_err() {
                    continue;
                }
                if let Ok(text) = fs::read_to_string(&path)
                    && let Some(signal) = ReleaseBuildSignal::from_text(&text)
                {
                    let digest = signal.signed_digest();
                    let mut evicted = None;
                    if self.signals.add(&signal, &weights, &mut evicted) == Ok(true) {
                        if let Some(gone) = evicted {
                            self.signer_active_signal.retain(|_, (d, _)| *d != gone);
                        }
                        self.signer_active_signal
                            .insert(signal.signer_address(), (digest, signal.build_hash));
                    }
                }
            }
        }
    }
}

/// Loads persisted `<digest_hex> <accepted_epoch>` sidecar records (`SC-HIGH-04`).
fn load_rotation_acceptance_epochs(path: &Path) -> BTreeMap<Hash32, u64> {
    let mut out = BTreeMap::new();
    if crate::binary_swap::ensure_not_symlink(path).is_err() {
        return out;
    }
    let Ok(text) = fs::read_to_string(path) else {
        return out;
    };
    for line in text.lines().take(MAX_RELEASE_POLICY_REPLAY_ROTATIONS) {
        if let Some((hex, ep)) = line.trim().split_once(' ')
            && let (Some(bytes), Ok(epoch)) =
                (xcr_release::decode_hex_32(hex), ep.trim().parse::<u64>())
        {
            out.entry(Hash32(bytes)).or_insert(epoch);
        }
    }
    out
}

/// Atomically records `(rotation_digest, accepted_epoch)` in `authority_chain_epochs.txt` so
/// pre-sunset legacy `K0 -> P1` rotations survive restarts past Year 10 (`SC-HIGH-04`).
fn persist_rotation_acceptance_epoch(
    path: &Path,
    digest: Hash32,
    accepted_epoch: u64,
) -> io::Result<()> {
    let mut entries = load_rotation_acceptance_epochs(path);
    entries.entry(digest).or_insert(accepted_epoch);
    let mut text = String::new();
    for (d, ep) in entries
        .into_iter()
        .take(MAX_RELEASE_POLICY_REPLAY_ROTATIONS)
    {
        text.push_str(&format!("{} {ep}\n", d.to_hex()));
    }
    durable_write(path, &text)
}

/// Rebuilds a persisted `ReleaseAuthorityChain` with full `P-C05` founder-sunset anchoring:
///
/// - Checkpointed chains (`XCR_RELEASE_AUTHORITY_CHECKPOINT_V1`) and chains carrying signed
///   `rotation_epoch: Some(_)` steps delegate strictly to
///   [`ReleaseAuthorityChain::from_stored_text_with_anchor`], failing closed on any unanchored
///   post-Year-10 founder rotation (blocking Year-20 backdate attacks!).
/// - Legacy unsigned-epoch (`rotation_epoch: None`) rotations accepted locally by this node before
///   Year 10 (recorded in `authority_chain_epochs.txt`) retain `SC-HIGH-04` restart continuity.
fn rebuild_persisted_authority_chain(
    root: ReleaseAuthority,
    text: &str,
    current_epoch: u64,
    accepted_epochs: &BTreeMap<Hash32, u64>,
    pre_sunset_anchor: Option<(&PreSunsetAnchor, &ChainDomain, &QuorumCommittee)>,
) -> ReleaseAuthorityChain {
    let mut segments = text.split("---\n");
    let Some(first) = segments.next() else {
        return ReleaseAuthorityChain::new(root);
    };
    if let Some(ck) = ReleaseAuthorityCheckpoint::from_text(first) {
        // Post-sunset rotations no longer advance `last_custodian_activity_epoch` (`DA-C2-01`),
        // so incorporate the highest locally accepted rotation epoch recorded for rotations
        // actually present in this persisted chain (never lowering `eval_epoch` below
        // `current_epoch`, preserving `P-C05` and `RB2-H02`).
        let mut chain_eval_epoch = current_epoch;
        for rot in &ck.proof_rotations {
            if let Some(&ep) = accepted_epochs.get(&rot.signing_digest()) {
                chain_eval_epoch = chain_eval_epoch.max(ep);
            }
        }
        for seg in segments.take(MAX_RELEASE_POLICY_CHAIN) {
            if let Some(rot) = ReleasePolicyRotation::from_text(seg)
                && let Some(&ep) = accepted_epochs.get(&rot.signing_digest())
            {
                chain_eval_epoch = chain_eval_epoch.max(ep);
            }
        }
        return ReleaseAuthorityChain::from_stored_text_with_anchor(
            root,
            text,
            EpochId(chain_eval_epoch),
            pre_sunset_anchor,
        );
    }

    let stored = ReleaseAuthorityChain::parse_stored(text);
    let mut chain_eval_epoch = current_epoch;
    for rot in &stored {
        if let Some(&ep) = accepted_epochs.get(&rot.signing_digest()) {
            chain_eval_epoch = chain_eval_epoch.max(ep);
        }
    }
    // `RB2-H02`: Once `current_epoch >= FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`, NEVER let
    // unauthenticated local `authority_chain_epochs.txt` downgrade `eval_epoch` below
    // `current_epoch`. Always evaluate at `chain_eval_epoch >= current_epoch` so EVERY
    // founder-signed rotation (including legacy `rotation_epoch: None`) without a BFT-certified
    // `PreSunsetAnchor` fails closed!
    if chain_eval_epoch >= xcr_release::FOUNDER_RELEASE_KEY_SUNSET_EPOCHS
        || pre_sunset_anchor.is_some()
        || stored.iter().all(|r| r.rotation_epoch.is_some())
    {
        return ReleaseAuthorityChain::rebuild_at_epoch_with_anchor(
            root,
            stored,
            EpochId(chain_eval_epoch),
            pre_sunset_anchor,
        );
    }

    let start = stored
        .iter()
        .position(|r| r.previous == root)
        .unwrap_or(stored.len());
    let mut chain = ReleaseAuthorityChain::new(root);
    let mut prev_step_epoch = 0u64;
    for rot in stored
        .into_iter()
        .skip(start)
        .take(MAX_RELEASE_POLICY_REPLAY_ROTATIONS)
    {
        let eval_epoch = if let Some(rot_ep) = rot.rotation_epoch {
            if rot_ep > current_epoch {
                break;
            }
            prev_step_epoch = prev_step_epoch.max(rot_ep);
            current_epoch
        } else {
            let recorded = accepted_epochs
                .get(&rot.signing_digest())
                .copied()
                .unwrap_or(current_epoch);
            if recorded > current_epoch || recorded < prev_step_epoch {
                break;
            }
            prev_step_epoch = recorded;
            recorded
        };
        if chain
            .extend_with_anchor(rot, eval_epoch, pre_sunset_anchor)
            .is_err()
        {
            break;
        }
    }
    chain
}

/// Appends one length-prefixed signal text to a compact `XCRSIG01` log file via
/// `xcr_wire_protocol::release_wire::encode_signal_log_record`, refusing symlinks and capping
/// total file size at [`MAX_SIGNAL_LOG_BYTES`].
fn append_compact_signal(path: &Path, signal_text: &str) -> io::Result<()> {
    if signal_text.len() > MAX_RELEASE_SIGNAL_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "release signal exceeds MAX_RELEASE_SIGNAL_BYTES",
        ));
    }
    crate::binary_swap::ensure_not_symlink(path)?;
    let existing_len = match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_file() => m.len(),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "signal log path is not a regular file",
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e),
    };
    let need_header = existing_len == 0;
    let frame = encode_signal_log_record(signal_text, need_header).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "release signal empty or exceeds MAX_RELEASE_SIGNAL_BYTES",
        )
    })?;
    if existing_len.saturating_add(frame.len() as u64) > MAX_SIGNAL_LOG_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::FileTooLarge,
            "compact signal log exceeded size cap",
        ));
    }

    let mut opts = fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(&frame)
}

/// Reads up to [`MAX_SIGNERS_PER_RELEASE_DIGEST`] framed signal texts from a compact `XCRSIG01`
/// log file via `xcr_wire_protocol::release_wire::decode_signal_log`, stopping cleanly on any
/// trailing torn record.
fn read_compact_signal_log(path: &Path) -> io::Result<Vec<String>> {
    crate::binary_swap::ensure_not_symlink(path)?;
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() || meta.len() > MAX_SIGNAL_LOG_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "signal log invalid or exceeds size cap",
        ));
    }
    let bytes = fs::read(path)?;
    Ok(decode_signal_log(&bytes).unwrap_or_default())
}

/// Parses `SealHeader::extensions` sequentially by canonical structured record boundaries
/// (mirroring `xcr_wire_protocol::p2p::sync_envelopes`'s TLV walker, `S3-DIFF-REDTEAM` P2 #6,
/// `RC-CORE-1-03`):
/// - Fixed 36-byte `XCRC` (`CHECKPOINT_SEAL_EXT_MAGIC || 32-byte digest`) records are extracted;
/// - Fixed 36-byte `XCRP` (`PRE_SUNSET_ROTATION_EXT_MAGIC || 32-byte digest`) records are skipped;
/// - Forward-compatible structured TLV records (`[tag: 4 B][len: u32 LE][val: len B]`, including
///   40-byte `XCRR` RPO-256 committee root extensions) are stepped past safely via checked
///   arithmetic;
/// - Any truncated record, length overflow, or trailing unframed bytes fails closed (`Vec::new()`).
///
/// Unlike an unstructured `.windows(36)` byte scan, raw `b"XCRC" || <32 bytes>` sequences
/// embedded inside an unrelated TLV extension payload or inside an `XCRP` digest are NEVER
/// misidentified as trusted checkpoint commitments.
fn extract_framed_seal_checkpoint_digests(extensions: &[u8]) -> Vec<Hash32> {
    const FIXED_COMMITMENT_RECORD_LEN: usize = 4 + 32;
    let mut found = Vec::new();
    let mut pos = 0usize;
    while pos < extensions.len() {
        let Some(tag_end) = pos.checked_add(4) else {
            return Vec::new();
        };
        let Some(tag) = extensions.get(pos..tag_end) else {
            return Vec::new();
        };
        if tag == CHECKPOINT_SEAL_EXT_MAGIC {
            let Some(next) = pos.checked_add(FIXED_COMMITMENT_RECORD_LEN) else {
                return Vec::new();
            };
            let Some(digest_slice) = extensions.get(tag_end..next) else {
                return Vec::new();
            };
            let mut raw = [0u8; 32];
            raw.copy_from_slice(digest_slice);
            let digest = Hash32(raw);
            if !found.contains(&digest) {
                found.push(digest);
            }
            pos = next;
        } else if tag == PRE_SUNSET_ROTATION_EXT_MAGIC {
            let Some(next) = pos.checked_add(FIXED_COMMITMENT_RECORD_LEN) else {
                return Vec::new();
            };
            if next > extensions.len() {
                return Vec::new();
            }
            pos = next;
        } else {
            let Some(len_end) = pos.checked_add(8) else {
                return Vec::new();
            };
            let Some(len_slice) = extensions.get(tag_end..len_end) else {
                return Vec::new();
            };
            let Ok(len_arr) = <[u8; 4]>::try_from(len_slice) else {
                return Vec::new();
            };
            let val_len = u32::from_le_bytes(len_arr) as usize;
            let Some(next) = len_end.checked_add(val_len) else {
                return Vec::new();
            };
            if next > extensions.len() {
                return Vec::new();
            }
            pos = next;
        }
    }
    found
}

/// Computes `xcr-protocol`'s canonical authority fingerprint by delegating directly to
/// [`ReleaseAuthorityChain::new`] + [`ReleaseAuthorityChain::checkpoint`] (zero hash duplication).
fn authority_fingerprint_via_protocol(auth: &ReleaseAuthority) -> Option<Hash32> {
    ReleaseAuthorityChain::new(*auth)
        .checkpoint()
        .seen_authority_hashes
        .into_iter()
        .next()
}

/// Writes `text` to `path` through a synced unique temporary file, refusing symlinks, so a crash
/// leaves either the old or the complete new file.
fn durable_write(path: &Path, text: &str) -> io::Result<()> {
    crate::binary_swap::write_regular_file_atomically(path, text.as_bytes())
}
