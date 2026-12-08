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
//! The release keys decide when an update can be sent, in both phases. A release must be
//! signed by the head of the release authority chain: the authority this build pinned, followed
//! through every replacement policy the previous one signed ([`ReleaseAuthorityChain`]).
//!
//! A node installs that update only when the Phase 2 rules hold, and those rules apply in
//! Phase 1 as well. Miners holding 85% of the window's compute must have signalled for its
//! reproducible build ([`ReleaseBuildSignal`]), it must have stayed above 85% for the grace
//! period, and it must still be there when it installs. The shadow run is a separate check,
//! made before the binary is swapped.
//!
//! The ledger records the epoch the Phase 2 thresholds are met
//! (`xcr_state::release_handover`). The updater takes that epoch from the ledger after every
//! seal, at startup and after a catch-up sync. That record does not take the keys off the
//! decision to send an update. At every seal the node measures the compute the seals of the
//! last 30 days credit to each author ([`SealedComputeWindow`]): build signals count at those
//! weights.
//!
//! Replacement policies and build signals travel between nodes in `AnnounceNodeRelease`, like
//! a manifest: the text's `format=` line says which it is.

use super::*;
use xcr_release::{
    NODE_RELEASE_MANIFEST_FORMAT, RELEASE_POLICY_ROTATION_FORMAT, RELEASE_SIGNAL_FORMAT,
    ReleaseBuildSignal, ReleasePolicyRotation, verify_release_authority_at_epoch,
};

/// The replacement policies this node accepted, in order.
const AUTHORITY_CHAIN_FILE: &str = "authority_chain.txt";
/// The handover epoch, once the keys retired, and when each build was first seen backed.
const HANDOVER_FILE: &str = "handover.txt";
/// The compute window's closed buckets, rewritten when a bucket closes (once a day).
const COMPUTE_WINDOW_FILE: &str = "compute_window.txt";
/// The compute window's open bucket and last epoch, rewritten at every seal.
const COMPUTE_WINDOW_OPEN_FILE: &str = "compute_window_open.txt";
/// Build signals, one file each, under a folder per signed digest.
const SIGNALS_DIR: &str = "signals";

/// What kind of release document a text is, by its `format=` line.
enum ReleaseDocument {
    Manifest,
    Rotation,
    Signal,
    Unknown,
}

fn document_kind(text: &str) -> ReleaseDocument {
    let format = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .and_then(|l| l.strip_prefix("format="))
        .map(str::trim);
    match format {
        Some(NODE_RELEASE_MANIFEST_FORMAT) => ReleaseDocument::Manifest,
        Some(RELEASE_POLICY_ROTATION_FORMAT) => ReleaseDocument::Rotation,
        Some(RELEASE_SIGNAL_FORMAT) => ReleaseDocument::Signal,
        _ => ReleaseDocument::Unknown,
    }
}

/// `true` for a replacement release policy or a build signal: a release document that is not a
/// manifest and comes without a binary.
pub fn is_release_side_document(text: &str) -> bool {
    matches!(
        document_kind(text),
        ReleaseDocument::Rotation | ReleaseDocument::Signal
    )
}

impl NodeSwarmUpdater {
    /// Uses `rules` for the compute window and the grace period instead of the 30 days of §3,
    /// which every network uses. For tests.
    pub fn with_handover_rules(mut self, rules: ReleaseHandoverRules) -> Self {
        self.handover_rules = rules;
        self.compute_window = self.load_compute_window();
        self.reload_signals();
        self
    }

    fn load_compute_window(&self) -> SealedComputeWindow {
        let dir = self.releases_dir();
        let closed = fs::read_to_string(dir.join(COMPUTE_WINDOW_FILE)).unwrap_or_default();
        let open = fs::read_to_string(dir.join(COMPUTE_WINDOW_OPEN_FILE)).unwrap_or_default();
        SealedComputeWindow::from_text(&(closed + &open), self.handover_rules.window_epochs)
    }

    /// Who may publish releases now.
    pub const fn release_phase(&self) -> ReleaseAuthorityPhase {
        self.phase
    }

    /// The authority a release must be signed by while the keys hold.
    pub fn current_release_authority(&self) -> &ReleaseAuthority {
        self.chain.head()
    }

    /// The replacement policies from the pinned authority to the current one, as text, to hand
    /// to a peer before a manifest the current authority signed.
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
        match document_kind(text) {
            ReleaseDocument::Manifest => self.ingest_manifest(text, active_epoch),
            ReleaseDocument::Rotation => self.ingest_policy_rotation(text, active_epoch),
            ReleaseDocument::Signal => self.ingest_build_signal(text),
            ReleaseDocument::Unknown => Err("unknown release document".to_owned()),
        }
    }

    /// Takes a replacement release policy. It must hand over from the current authority and be
    /// signed by it; the keys must not have retired.
    pub fn ingest_policy_rotation(
        &mut self,
        text: &str,
        active_epoch: u64,
    ) -> Result<bool, String> {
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
            let _ = durable_write(&dir.join(AUTHORITY_CHAIN_FILE), &self.chain.to_text());
            eprintln!(
                "[self-update] release authority is now {}:{}",
                self.chain.head().classical_pubkey_hex(),
                self.chain.head().authority_key_hex()
            );
        }
        Ok(added)
    }

    /// Takes a miner's signal for a reproducible build. Counted only if the signer has compute
    /// in this node's window. Signals are kept in both phases, so a build can be backed the
    /// moment the keys retire.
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
            let _ = fs::remove_dir_all(signals_dir.join(gone.to_hex()));
        }
        if added {
            let dir = signals_dir.join(signal.signed_digest().to_hex());
            let _ = fs::create_dir_all(&dir);
            let _ = fs::write(
                dir.join(format!(
                    "{}.txt",
                    Hash32(signal.signer_address().0).to_hex()
                )),
                signal.to_text(),
            );
            self.refresh_backing(self.compute_window.last_epoch().unwrap_or(0));
        }
        Ok(added)
    }

    pub(super) fn note_custodian_activity(&mut self, epoch: u64) {
        if epoch > self.last_custodian_activity_epoch {
            self.last_custodian_activity_epoch = epoch;
            self.save_handover_state();
        }
    }

    /// Whether the keys (or, after 5 years of total custodian silence, an 85% compute
    /// supermajority under `SR-13`) have allowed this update to be sent.
    pub(super) fn release_authorized(&self, manifest: &NodeReleaseManifest, epoch: u64) -> bool {
        if verify_release_authority_at_epoch(
            epoch,
            manifest,
            self.chain.head(),
            ReleaseAuthorityPhase::Keyholders,
            None,
        ) {
            return true;
        }
        // `SR-13` Custodian-Extinction Sunset: if all `k`-of-`n` custodians have been silent for
        // `>= 5 years` (`2,628,000` epochs) AND the 30-day decentralized compute vote is active
        // and backs `manifest`'s reproducible build at `>= 85%`, allow the release to proceed
        // through the full 30-day grace, constitution, and shadow-run checks so the network can
        // never permanently freeze.
        self.compute_window.requires_supermajority()
            && epoch
                >= self
                    .last_custodian_activity_epoch
                    .saturating_add(xcr_release::CUSTODIAN_INACTIVITY_SUNSET_EPOCHS)
            && self.build_backed(&manifest.reproducible_build_hash())
    }

    /// Whether `manifest` may replace the running binary at `epoch`.
    ///
    /// Unanimous `n`-of-`n` threshold emergency patches (`SR-13`) backed by `>= 85%` compute may
    /// install after [`xcr_release::EMERGENCY_PATCH_GRACE_EPOCHS`] (`24h`) instead of waiting the
    /// standard 30-day grace period, while still passing constitution and shadow-run verification.
    pub(super) fn release_installable(&self, manifest: &NodeReleaseManifest, epoch: u64) -> bool {
        if !self.release_authorized(manifest, epoch) {
            return false;
        }
        if !self.compute_window.requires_supermajority() {
            return true;
        }
        let build_hash = manifest.reproducible_build_hash();
        let required_grace = if manifest.verify_unanimous_threshold_signatures(self.chain.head()) {
            self.handover_rules
                .grace_epochs
                .min(xcr_release::EMERGENCY_PATCH_GRACE_EPOCHS)
        } else {
            self.handover_rules.grace_epochs
        };
        self.build_backed(&build_hash)
            && self
                .backed_since
                .get(&build_hash)
                .is_some_and(|since| epoch >= since.saturating_add(required_grace))
    }

    /// 85% of the window's compute signalled for `build_hash`, measured over a whole window.
    fn build_backed(&self, build_hash: &Hash32) -> bool {
        self.compute_window.covers_full_window()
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
            "[self-update] the ledger recorded the Phase 2 thresholds at epoch {epoch}: the keys still decide when an update can be sent, and a node installs one only with 85% of compute behind it"
        );
        self.save_handover_state();
        self.refresh_backing(self.compute_window.last_epoch().unwrap_or(epoch));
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
        let bucket_before = self.compute_window.open_bucket();
        if !self
            .compute_window
            .observe_seal(epoch, shares.iter().copied())
        {
            return;
        }
        let dir = self.releases_dir();
        let _ = fs::create_dir_all(&dir);
        // The closed buckets first: after a crash between the two writes the files disagree
        // and the window starts again, never the other way round.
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
        self.refresh_backing(epoch);
    }

    /// Notes when each build first reached 85%, in both phases. Forgets builds that fell
    /// below it, so their grace period starts again, and takes the manifests of backed builds.
    fn refresh_backing(&mut self, epoch: u64) {
        let before = self.backed_since.clone();
        let backed: BTreeSet<Hash32> = self
            .signals
            .build_hashes()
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
        if text.is_empty() {
            return;
        }
        let dir = self.releases_dir();
        let _ = fs::create_dir_all(&dir);
        let _ = durable_write(&dir.join(HANDOVER_FILE), &text);
    }

    /// Reads the chain of replacement policies, the handover and the compute window from
    /// `<data_dir>/releases`. The chain is checked again from the pinned authority. Once the
    /// handover file names an epoch the keys stay retired, whatever else the files say.
    pub(super) fn load_release_authority_state(&mut self) {
        let dir = self.releases_dir();
        if let Ok(text) = fs::read_to_string(dir.join(AUTHORITY_CHAIN_FILE)) {
            self.chain = ReleaseAuthorityChain::rebuild(
                *self.chain.root(),
                ReleaseAuthorityChain::parse_stored(&text),
            );
        }
        if let Ok(text) = fs::read_to_string(dir.join(HANDOVER_FILE)) {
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
        self.compute_window = self.load_compute_window();
        self.reload_signals();
    }

    /// Counts the stored build signals again against the current window.
    fn reload_signals(&mut self) {
        self.signals = ReleaseSignalTally::default();
        let weights = self.compute_window.weights();
        let Ok(digests) = fs::read_dir(self.releases_dir().join(SIGNALS_DIR)) else {
            return;
        };
        for digest_dir in digests.flatten() {
            let Ok(files) = fs::read_dir(digest_dir.path()) else {
                continue;
            };
            for file in files.flatten() {
                if let Ok(text) = fs::read_to_string(file.path())
                    && let Some(signal) = ReleaseBuildSignal::from_text(&text)
                {
                    let _ = self.signals.add(&signal, &weights, &mut None);
                }
            }
        }
    }
}

/// Writes `text` to `path` through a temporary file, so a crash leaves the old or the new file.
fn durable_write(path: &Path, text: &str) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path)
}
