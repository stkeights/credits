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

use std::io::{Read, Write};

use super::*;
use xcr_release::{ReleaseBuildSignal, ReleasePolicyRotation, verify_release_authority_at_epoch};
use xcr_wire_protocol::release_wire::{
    MAX_RELEASE_SIGNAL_BYTES, MAX_SIGNERS_PER_RELEASE_DIGEST, MAX_TRACKED_RELEASE_BUILDS,
    ReleaseInstallContext, ReleaseInstallRefused, ReleaseInstallVerdict,
    check_frozen_mainnet_release, verify_release_installable,
};
pub use xcr_wire_protocol::update_abi::is_release_side_document;
use xcr_wire_protocol::update_abi::{ReleaseDocumentKind, classify_release_document};

/// The replacement policies this node accepted, in order (checkpointed for 1,000+ years, `[S3-03]`).
const AUTHORITY_CHAIN_FILE: &str = "authority_chain.txt";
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
/// Magic header for each compact signal log (`XCRSIG01`).
const SIGNAL_LOG_MAGIC: &[u8; 8] = b"XCRSIG01";
/// Maximum byte size of a single digest's compact signal log (`64 MiB`).
const MAX_SIGNAL_LOG_BYTES: u64 = 64 * 1024 * 1024;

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
                if bytes.len() <= xcr_release::MAX_COMPACT_COMPUTE_WINDOW_BYTES {
                    let _ = fs::create_dir_all(&dir);
                    let _ = crate::binary_swap::write_regular_file_atomically(&bin_path, &bytes);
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

    fn save_compact_compute_window(&self) {
        let bytes = self.compact_compute_window.to_bytes();
        if bytes.len() > xcr_release::MAX_COMPACT_COMPUTE_WINDOW_BYTES {
            return;
        }
        let dir = self.releases_dir();
        let _ = fs::create_dir_all(&dir);
        let _ = crate::binary_swap::write_regular_file_atomically(
            &dir.join(COMPACT_COMPUTE_WINDOW_BIN_FILE),
            &bytes,
        );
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
    }

    /// Who may publish releases now (persisted phase prior to inactivity sunset evaluation).
    pub const fn release_phase(&self) -> ReleaseAuthorityPhase {
        self.phase
    }

    /// Effective release authority phase at `current_epoch`, automatically enforcing
    /// [`xcr_release::CUSTODIAN_INACTIVITY_SUNSET_EPOCHS`] (`5 years`) into keyholder-free Phase 2
    /// if all custodians disappear (`[S3-03]`).
    pub const fn effective_release_phase(&self, current_epoch: u64) -> ReleaseAuthorityPhase {
        effective_release_phase(
            self.phase,
            current_epoch,
            self.last_custodian_activity_epoch,
        )
    }

    /// Latest epoch at which the active keyholder authority signed a release or policy rotation.
    pub const fn last_custodian_activity_epoch(&self) -> u64 {
        self.last_custodian_activity_epoch
    }

    /// Scalable per-epoch aggregated PoNC-work release window (`< 2 MiB` even at 1B miners, `[S3-04]`).
    pub const fn compact_compute_window(&self) -> &CompactSealedComputeWindow {
        &self.compact_compute_window
    }

    /// Current basis-point compute backing (`0..=10_000`) for `build_hash`.
    pub fn build_backing_bps(&self, build_hash: &Hash32) -> u64 {
        if self.compact_compute_window.total_physical_ponc_work() > 0 {
            self.compact_compute_window.backing_bps(build_hash)
        } else {
            self.signals.backing_bps(
                build_hash,
                &self.compute_window.weights(),
                self.compute_window.total_weight(),
            )
        }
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

    /// Compacts all active policy rotations into a finalized [`ReleaseAuthorityCheckpoint`]
    /// anchored to `seal_header_hash` and persists the checkpointed chain durably (`[S3-03]`).
    pub fn compact_and_anchor_authority_chain(
        &mut self,
        seal_header_hash: Hash32,
    ) -> ReleaseAuthorityCheckpoint {
        let checkpoint = self.chain.compact_and_anchor(seal_header_hash);
        let dir = self.releases_dir();
        let _ = fs::create_dir_all(&dir);
        let _ = durable_write(
            &dir.join(AUTHORITY_CHAIN_FILE),
            &self.chain.to_checkpointed_text(),
        );
        checkpoint
    }

    /// The replacement policies from the pinned authority (or checkpoint) to the current one, as
    /// text, to hand to a peer before a manifest the current authority signed.
    pub fn authority_chain_texts(&self) -> Vec<String> {
        self.chain
            .rotations()
            .iter()
            .map(ReleasePolicyRotation::to_text)
            .collect()
    }

    /// Takes a release document from a peer or the operator: a manifest, a replacement policy
    /// or a build signal. `Ok(true)` the first time it is accepted, so the caller passes it on.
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
            ReleaseDocumentKind::Unknown => Err("unknown release document".to_owned()),
        }
    }

    /// Takes a replacement release policy. It must hand over from the current authority and be
    /// signed by it; the keys must not have retired.
    pub fn ingest_policy_rotation(
        &mut self,
        text: &str,
        active_epoch: u64,
    ) -> Result<bool, String> {
        if self.refuses_releases {
            return Err(REFUSING_RELEASES.to_owned());
        }
        let rotation = ReleasePolicyRotation::from_text(text)
            .ok_or_else(|| "malformed release policy rotation".to_owned())?;
        let added = self
            .chain
            .extend(rotation, active_epoch)
            .map_err(|why| format!("SECURITY ALERT: refused release policy rotation: {why}"))?;
        if added {
            self.note_custodian_activity(active_epoch);
            let dir = self.releases_dir();
            let _ = fs::create_dir_all(&dir);
            let _ = durable_write(
                &dir.join(AUTHORITY_CHAIN_FILE),
                &self.chain.to_checkpointed_text(),
            );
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
    /// in this node's window. Signals are stored in one bounded compact log file per tracked
    /// digest (`releases/signals/<digest>.log`) rather than one file per signer (WAL Audit C-10).
    pub fn ingest_build_signal(&mut self, text: &str) -> Result<bool, String> {
        let signal = ReleaseBuildSignal::from_text(text)
            .ok_or_else(|| "malformed build signal".to_owned())?;
        let weights = self.compute_window.weights();
        let mut evicted = None;
        let added = self
            .signals
            .add(&signal, &weights, &mut evicted)
            .map_err(|why| format!("refused build signal: {why:?}"))?;
        let signals_dir = self.releases_dir().join(SIGNALS_DIR);
        if let Some(gone) = evicted {
            self.persisted_signal_counts.remove(&gone);
            let _ = fs::remove_file(signals_dir.join(format!("{}.log", gone.to_hex())));
            let _ = fs::remove_dir_all(signals_dir.join(gone.to_hex()));
        }
        if added {
            let digest = signal.signed_digest();
            let log_path = self.signal_log_path(&digest);
            let count = self.persisted_signal_counts.entry(digest).or_insert(0);
            if *count < MAX_SIGNERS_PER_RELEASE_DIGEST {
                let _ = fs::create_dir_all(&signals_dir);
                if append_compact_signal(&log_path, &signal.to_text()).is_ok() {
                    *count += 1;
                }
            }
            if !self.prefer_work_tallies {
                self.compact_compute_window = CompactSealedComputeWindow::from_legacy_window(
                    &self.compute_window,
                    &self.signals,
                );
                self.save_compact_compute_window();
            }
            self.refresh_backing(self.last_observed_compute_epoch().unwrap_or(0));
        }
        Ok(added)
    }

    pub(super) fn note_custodian_activity(&mut self, epoch: u64) {
        if epoch > self.last_custodian_activity_epoch {
            self.last_custodian_activity_epoch = epoch;
            self.save_handover_state();
        }
    }

    /// Whether `manifest` is authorized for ingestion/staging at `epoch` AND conforms to the
    /// **Frozen Mainnet Protocol Invariant** (`check_frozen_mainnet_release`) on Mainnet.
    ///
    /// Accepts:
    /// 1. A manifest carrying valid keyholder signatures under the active (non-sunset) release
    ///    authority (including agile `SLH-DSA-256s` and threshold multisig policies); OR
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
        let authority = self.chain.head();
        let keyholder_ok = (self.safeguards.network != NetworkProfile::Mainnet
            || authority.is_mainnet_ready())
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
        let effective = self.effective_release_phase(epoch);
        matches!(effective, ReleaseAuthorityPhase::Network { .. })
            && self.build_backed(&manifest.reproducible_build_hash())
    }

    /// Initializes a verified [`SwarmChunkAssembler`] for `manifest` and `target`: uses
    /// [`SwarmChunkAssembler::from_node_manifest`] for keyholder-signed manifests (including
    /// `SLH-DSA-256s` and threshold policies) and falls back to
    /// [`SwarmChunkAssembler::from_installable_node_manifest`] for keyholder-free Phase-2
    /// `NodeReleaseManifest::unsigned(...)` releases backed by `>= 85%` sealed PoNC compute
    /// (`[S3-03]`).
    pub(super) fn new_chunk_assembler_for(
        &self,
        manifest: &NodeReleaseManifest,
        target: PlatformTarget,
        active_epoch: u64,
    ) -> Result<SwarmChunkAssembler, ChunkAssemblyError> {
        if let Ok(asm) =
            SwarmChunkAssembler::from_node_manifest(manifest, self.chain.head(), target)
        {
            return Ok(asm);
        }
        let rules = RuleSchedule::for_network(self.safeguards.network);
        let staging_rules = ReleaseHandoverRules {
            window_epochs: self.handover_rules.window_epochs,
            grace_epochs: 0,
        };
        let ctx = ReleaseInstallContext {
            network: self.safeguards.network,
            current_epoch: EpochId(active_epoch),
            authority: self.chain.head(),
            phase: self.phase,
            handover_rules: staging_rules,
            compute_window: &self.compute_window,
            signals: &self.signals,
            backed_since_epoch: Some(EpochId(active_epoch)),
            current_rules: &rules,
            candidate_rules: None,
            candidate_rule_entries: None,
            last_authority_activity_epoch: Some(EpochId(self.last_custodian_activity_epoch)),
            compact_compute_window: Some(&self.compact_compute_window),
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
            phase: self.phase,
            handover_rules: self.handover_rules,
            compute_window: &self.compute_window,
            signals: &self.signals,
            backed_since_epoch: self.backed_since.get(&build_hash).copied().map(EpochId),
            current_rules: rules,
            candidate_rules: None,
            candidate_rule_entries: None,
            last_authority_activity_epoch: Some(EpochId(self.last_custodian_activity_epoch)),
            compact_compute_window: Some(&self.compact_compute_window),
        };
        verify_release_installable(manifest, &ctx)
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
        !self.prefer_work_tallies
            && self.compute_window.covers_full_window()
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
        self.save_handover_state();
        self.refresh_backing(self.last_observed_compute_epoch().unwrap_or(epoch));
    }

    /// Records one sealed epoch's compact aggregated PoNC-work release-signal tally directly into
    /// [`CompactSealedComputeWindow`] (`[S3-04]`, zero 16,384 signer cap, `< 2 MiB` on disk even
    /// at 1B miners).
    ///
    /// Safe to invoke either standalone (or via [`Self::on_epoch_sealed_with_tally`]) OR right
    /// alongside [`Self::on_epoch_sealed`] for the same epoch.
    pub fn record_sealed_epoch_work_tally(&mut self, tally: EpochReleaseWorkTally) -> bool {
        let epoch = tally.epoch;
        if let Some((legacy_ep, prev_compact)) = self.compact_before_last_legacy.take()
            && legacy_ep == epoch
        {
            self.compact_compute_window = prev_compact;
        }
        self.prefer_work_tallies = true;
        if !self.compact_compute_window.observe_epoch(tally) {
            return false;
        }
        self.save_compact_compute_window();
        self.refresh_backing(epoch);
        true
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
        self.save_compact_compute_window();

        // Preserve legacy text persistence only while miner cardinality is small so large fleets
        // never hit `MAX_COMPUTE_WINDOW_TEXT_BYTES` restart self-wipes (`[S3-04]`).
        if self.compute_window.weights().len() <= MAX_LEGACY_COMPUTE_WINDOW_PERSIST_MINERS {
            let dir = self.releases_dir();
            let _ = fs::create_dir_all(&dir);
            if self.compute_window.open_bucket() != bucket_before {
                let _ = durable_write(
                    &dir.join(COMPUTE_WINDOW_FILE),
                    &self.compute_window.closed_buckets_text(),
                );
            }
            let _ = durable_write(
                &dir.join(COMPUTE_WINDOW_OPEN_FILE),
                &self.compute_window.open_bucket_text(),
            );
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
        if self.backed_since != before {
            self.save_handover_state();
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
        if persist_changes && self.backed_since != before {
            self.save_handover_state();
        }
    }

    fn save_handover_state(&self) {
        let mut text = String::new();
        if let ReleaseAuthorityPhase::Network {
            keys_retired_at_epoch,
        } = self.phase
        {
            text.push_str(&format!("keys_retired_at_epoch={keys_retired_at_epoch}\n"));
        }
        if self.last_custodian_activity_epoch > 0 {
            text.push_str(&format!(
                "last_custodian_activity_epoch={}\n",
                self.last_custodian_activity_epoch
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
                let _ = fs::remove_file(&path);
            }
            return;
        }
        let dir = self.releases_dir();
        let _ = fs::create_dir_all(&dir);
        let _ = durable_write(&path, &text);
    }

    /// Reads the handover state, compute window, signals, and replacement-policy chain from
    /// `<data_dir>/releases`. Rebuilds `self.chain` with [`ReleaseAuthorityChain::rebuild_at_epoch`]
    /// AFTER loading epoch state (WAL Audit C-9, M-2). Once the handover file names an epoch (or
    /// contains unrecognized content), the keys stay retired (fail-closed to Phase 2).
    pub(super) fn load_release_authority_state(&mut self) {
        let dir = self.releases_dir();
        self.backed_since.clear();
        self.last_custodian_activity_epoch = 0;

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
                } else if let Some(v) = line.strip_prefix("last_custodian_activity_epoch=") {
                    if let Ok(ep) = v.trim().parse::<u64>() {
                        self.last_custodian_activity_epoch =
                            self.last_custodian_activity_epoch.max(ep);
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
                && !saw_phase_marker
                && !text.trim().is_empty()
                && !text.lines().all(|l| {
                    l.trim().is_empty()
                        || l.starts_with("last_custodian_activity_epoch=")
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
        self.reload_signals();
        let (compact_window, loaded_from_compact, compact_mismatch) =
            self.load_compact_compute_window();
        self.compact_compute_window = compact_window;
        self.prefer_work_tallies =
            loaded_from_compact && self.compute_window.last_epoch().is_none();
        self.compact_before_last_legacy = None;
        self.prune_stale_backed_since(!(legacy_mismatch || compact_mismatch));

        let current_epoch = self.current_authority_eval_epoch();

        let chain_path = dir.join(AUTHORITY_CHAIN_FILE);
        if crate::binary_swap::ensure_not_symlink(&chain_path).is_ok()
            && let Ok(text) = fs::read_to_string(&chain_path)
        {
            self.chain = ReleaseAuthorityChain::from_stored_text_at_epoch(
                *self.chain.root(),
                &text,
                EpochId(current_epoch),
            );
        }
    }

    /// Counts the stored build signals again against the current compute window from the compact
    /// per-digest logs (`releases/signals/<digest>.log`, plus read-only legacy fallback for
    /// upgrades, strictly bounded to `MAX_TRACKED_RELEASE_BUILDS` digests and
    /// `MAX_SIGNERS_PER_RELEASE_DIGEST` records per digest).
    fn reload_signals(&mut self) {
        self.signals = ReleaseSignalTally::default();
        self.persisted_signal_counts.clear();
        let weights = self.compute_window.weights();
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
                        if self.signals.add(&signal, &weights, &mut None) == Ok(true) {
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
                    let _ = self.signals.add(&signal, &weights, &mut None);
                }
            }
        }
    }
}

/// Appends one length-prefixed signal text to a compact `XCRSIG01` log file, refusing symlinks
/// and capping total file size at [`MAX_SIGNAL_LOG_BYTES`].
fn append_compact_signal(path: &Path, signal_text: &str) -> io::Result<()> {
    let payload = signal_text.as_bytes();
    if payload.len() > MAX_RELEASE_SIGNAL_BYTES {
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
    let added_bytes = (if need_header {
        SIGNAL_LOG_MAGIC.len()
    } else {
        0
    }) + 4
        + payload.len();
    if existing_len.saturating_add(added_bytes as u64) > MAX_SIGNAL_LOG_BYTES {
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
    let mut frame = Vec::with_capacity(added_bytes);
    if need_header {
        frame.extend_from_slice(SIGNAL_LOG_MAGIC);
    }
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    file.write_all(&frame)
}

/// Reads up to [`MAX_SIGNERS_PER_RELEASE_DIGEST`] framed signal texts from a compact `XCRSIG01`
/// log file, stopping cleanly on any trailing torn record.
fn read_compact_signal_log(path: &Path) -> io::Result<Vec<String>> {
    crate::binary_swap::ensure_not_symlink(path)?;
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() || meta.len() > MAX_SIGNAL_LOG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "signal log invalid or exceeds size cap",
        ));
    }
    let mut file = fs::File::open(path)?;
    let mut magic = [0u8; 8];
    if file.read_exact(&mut magic).is_err() || &magic != SIGNAL_LOG_MAGIC {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut len_buf = [0u8; 4];
    while out.len() < MAX_SIGNERS_PER_RELEASE_DIGEST {
        if file.read_exact(&mut len_buf).is_err() {
            break;
        }
        let len = u32::from_le_bytes(len_buf) as usize;
        if len == 0 || len > MAX_RELEASE_SIGNAL_BYTES {
            break;
        }
        let mut payload = vec![0u8; len];
        if file.read_exact(&mut payload).is_err() {
            break;
        }
        if let Ok(text) = String::from_utf8(payload) {
            out.push(text);
        }
    }
    Ok(out)
}

/// Writes `text` to `path` through a synced unique temporary file, refusing symlinks, so a crash
/// leaves either the old or the complete new file.
fn durable_write(path: &Path, text: &str) -> io::Result<()> {
    crate::binary_swap::write_regular_file_atomically(path, text.as_bytes())
}
