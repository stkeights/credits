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

#![forbid(unsafe_code)]

//! **P2P Merkle-Swarm Node Self-Updater (`NodeSwarmUpdater`)** with **`1% -> 10% -> 100%` Canary
//! Health Waves**, **Pre-Flight `--self-check` Verification**, **Boot-Health Watchdog Rollback**,
//! and **Testnet `PRACTICE_NETWORK_RUN` Auto-Migration**.
//!
//! Designed for `100,000+` everyday home & server operators:
//! 1. **Zero GitHub / CDN Single Point of Failure:** Releases propagate as post-quantum signed
//!    [`NodeReleaseManifest`]s over P2P (`AnnounceNodeRelease`) and `32 KiB` Merkle-verified
//!    chunks (`RequestReleaseChunk` / `ReleaseChunkData`). A node relays verified chunks to
//!    neighbors even before its own download finishes (pipelined BitTorrent swarm).
//! 2. **Consensus Sovereignty:** Installing a binary never changes consensus rules on its own;
//!    protocol rules still activate strictly via `RuleSchedule` (`>= 85%` compute signalling +
//!    grace period, `docs/UPGRADES.md` §3).
//! 3. **Safe Fleet Rollouts:** Deterministic per-node rollout slots (`1%` canary -> `9%` early ->
//!    `90%` smooth wave) prevent simultaneous network-wide reboots and halt rollouts if epoch
//!    sealing stalls.
//! 4. **Pre-Flight + Watchdog Rollback:** Every staged binary must pass `<bin> --self-check` in a
//!    subprocess before swapping `<exe>` -> `<exe>.prev`, and `update_boot_guard.txt` reverts to
//!    `<exe>.prev` automatically if the new binary crashes twice before reaching a healthy mesh loop.
//! 5. **Who May Publish (`docs/UPGRADES.md` §11):** the release keys decide when an update can
//!    be sent. There is no second phase. While the compute vote is too small or too concentrated
//!    to mean a network, the keys and the shadow run are enough and compute cannot veto. Once
//!    the window is full and no author holds more than 15%, a node installs only after 85% have
//!    signalled for a real rebuild and the grace period has passed (`handover`, `shadow`).

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_bulletproofs::BulletproofRange64;
use xcr_consensus::{NetworkProfile, RuleSchedule, SignalledDeploymentStatus};
use xcr_crypto::{Keypair, Scalar, SignatureScheme};
use xcr_p2p::{NodeUpdateStatusWire, P2pMessage, SeedNodeReleaseChunkWire};
use xcr_ponc::{ComputeShare, PoncVmConfig};
use xcr_primitives::{Address, Amount, EpochId, Hash32};
#[cfg(test)]
use xcr_release::verify_binary_chunk;
use xcr_release::{
    BinaryChunkTree, CanaryWave, NODE_RELEASE_CHUNK_BYTES, NodeBinaryArtifact, NodeReleaseManifest,
    PlatformTarget, ReleaseAuthority, ReleaseAuthorityChain, ReleaseAuthorityPhase,
    ReleaseHandoverRules, ReleaseSignalTally, SealedComputeWindow, effective_release_phase,
};
pub use xcr_release::{
    CompactSealedComputeWindow, EpochReleaseWorkTally, ReleaseAuthorityCheckpoint,
};
pub use xcr_wire_protocol::p2p::SwarmBitfieldWire;
pub use xcr_wire_protocol::release_wire::{PreSunsetAnchor, verify_authority_chain_at_epoch};
pub use xcr_wire_protocol::update_machine::{
    ChunkAssemblyError, ChunkIngestStatus, ConductBreachKind, EPOCH_SECS, MaySwapBinary,
    NoticePeriodAndRolloutGate, RolloutGateRefused, RolloutSchedule, ShadowReplayEvidence,
    SwapAuthorizationError, SwarmChunkAssembler, TrialConductGate, TrialConductPolicy,
    TrialRollbackReason, TrialVerdict, authorize_binary_swap,
};

/// Max concurrent `32 KiB` chunks requested in flight across P2P peers (`3 * 33 KiB = 99 KiB`),
/// sized below Linux's default `net.core.rmem_default = 212992` (`~106 KiB` after `sk_buff`
/// accounting) so pipelined chunk bursts never tail-drop in kernel UDP receive buffers.
const MAX_IN_FLIGHT_SWARM_CHUNKS: usize = 3;
/// Retry a chunk from a different peer if unanswered after `600ms`.
const CHUNK_REQUEST_TIMEOUT: Duration = Duration::from_millis(600);
/// Boot-health marker written right before swapping `<exe>` and cleared once `READY` is reached.
const BOOT_GUARD_FILE: &str = "update_boot_guard.txt";
/// SHA-256 of the bytes moved to `<exe>.prev`, written beside [`BOOT_GUARD_FILE`] at swap time.
const PREV_IMAGE_HASH_FILE: &str = "update_boot_prev.sha256";

/// Whether a verified release that passed all 5 `MaySwapBinary` gates (`--self-check`,
/// `--constitution-report`, `--shadow-replay`, notice/rollout, and `.prev` watchdog) and is
/// installed over the executable should immediately exec-replace this process.
///
/// Operators who want download/verify/stage without automatic restart configure
/// `--auto-update=stage` or `--auto-update=off` (checked before `ready_to_apply_authorized`).
pub fn exec_replaces_after_staged_release(network: NetworkProfile) -> bool {
    match network {
        NetworkProfile::Mainnet | NetworkProfile::TestnetBeta | NetworkProfile::LocalDevnet => true,
    }
}

/// `true` when `guard_text` is an `update_boot_guard.txt` whose `target_build` is `build`.
pub(crate) fn boot_guard_names_build(guard_text: &str, build: u64) -> bool {
    guard_text.lines().any(|line| {
        line.split_once('=').is_some_and(|(k, v)| {
            k.trim() == "target_build" && v.trim().parse::<u64>().ok() == Some(build)
        })
    })
}

/// Mainnet has already installed `build`: its boot guard names it. Swapping that build again
/// would replace the previous binary. Devnet and testnet restart on the first swap, so this
/// stays false for them.
pub fn mainnet_build_already_staged(network: NetworkProfile, data_dir: &Path, build: u64) -> bool {
    if exec_replaces_after_staged_release(network) {
        return false;
    }
    let text = fs::read_to_string(data_dir.join(BOOT_GUARD_FILE)).unwrap_or_default();
    boot_guard_names_build(&text, build)
}

mod binary_swap;
pub mod constitution;
mod handover;
pub mod health;
mod https_fallback;
mod rollout;
mod safeguards;
mod self_check;
mod settings;
pub mod shadow;
pub mod supervisor;
mod swarm;
mod swarm_chunks;
mod trial;

pub use binary_swap::*;
pub use handover::{SealedShareWork, is_release_side_document};
pub use self_check::*;
pub use settings::*;
pub use supervisor::*;
pub use swarm::*;
pub use swarm_chunks::{
    HTTPS_CANARY_STALL_MAX_SECS, HTTPS_CANARY_STALL_MIN_SECS, HTTPS_STALL_MAX_SECS,
    HTTPS_STALL_MIN_SECS, HTTPS_WAVE_CANARY_SLOT_LIMIT, HttpsFallbackSchedule,
    MAX_HTTPS_FALLBACK_ATTEMPTS, MAX_PENDING_SEEDER_ADVERTISED_PEERS, TARGET_ORIGIN_SEEDERS,
};

#[cfg(test)]
mod audit_hardening_tests;
#[cfg(test)]
mod notice_tests;
#[cfg(test)]
mod release_authority_attack_tests;
#[cfg(test)]
mod tests;
