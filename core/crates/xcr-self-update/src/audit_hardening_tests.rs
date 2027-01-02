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

//! Regression tests for WAL Audit C-9, C-10, H-2, H-3, H-4, H-8, M-1, M-2, M-3 and Boundary
//! Audit P2.4 in `xcr-self-update`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use xcr_crypto::MultisigPolicy;
use xcr_release::{
    ReleaseBuildSignal, ReleasePolicyRotation, derive_hybrid_release_keypair,
    derive_release_signing_keypair,
};
use xcr_wire_protocol::release_wire::ReleaseInstallRefused;

use super::*;

fn scratch(name: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!(
        "xcr_self_update_audit_{name}_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn other_target() -> PlatformTarget {
    if PlatformTarget::current() == Some(PlatformTarget::MacosX86_64) {
        PlatformTarget::LinuxAarch64
    } else {
        PlatformTarget::MacosX86_64
    }
}

fn member(seed: u8) -> Keypair {
    derive_hybrid_release_keypair(&[seed; 32]).0
}

fn policy(k: u8, seeds: &[u8]) -> MultisigPolicy {
    MultisigPolicy::new(k, seeds.iter().map(|s| member(*s).public_key()).collect()).unwrap()
}

fn classical(seed: u8) -> [u8; 32] {
    derive_release_signing_keypair(&[seed; 32]).1
}

fn signed_manifest(
    classical_seed: u8,
    pol: &MultisigPolicy,
    signers: &[u8],
    build: u64,
    proto_ver: u16,
    required_by_epoch: Option<u64>,
) -> NodeReleaseManifest {
    let art = NodeBinaryArtifact::from_binary(other_target(), &[build as u8; 4_096], None).unwrap();
    let (mut m, _) = NodeReleaseManifest::sign(
        &[classical_seed; 32],
        format!("0.9.{build}.0"),
        build,
        proto_ver,
        0,
        required_by_epoch,
        0,
        "audit test",
        vec![art],
    )
    .unwrap();
    let auth = ReleaseAuthority::threshold(classical(classical_seed), pol).unwrap();
    let digest = m.authority_signing_digest();
    let shares: Vec<_> = signers
        .iter()
        .map(|s| pol.sign_share(&mut member(*s), digest.as_bytes()).unwrap())
        .collect();
    let sig = pol.combine(&shares, digest.as_bytes()).unwrap();
    assert!(m.attach_authority_signature(&auth, &sig));
    m
}

/// WAL Audit C-9 & Boundary Audit P2.4:
/// 1. Mainnet rejects any release changing `protocol_version != max_known_version()`.
/// 2. Mainnet rejects any candidate `--constitution-report` mutating Mainnet rules / pause entries.
/// 3. Phase 2 (`ReleaseAuthorityPhase::Network`) with an empty compute window ALWAYS rejects
///    install (closing the empty-window fail-open bypass!).
#[test]
fn frozen_mainnet_protocol_and_phase2_empty_window_are_enforced() {
    let dir = scratch("c9_frozen_mainnet");
    let p0 = policy(2, &[1, 2, 3]);
    let root = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let mainnet_rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let frozen_ver = mainnet_rules.max_known_version();
    let next_build = xcr_primitives::BUILD_NUMBER + 10;

    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([1; 32]), AutoUpdateMode::Eager, root)
            .with_network(NetworkProfile::Mainnet);

    // 1. A manifest bumping `protocol_version` on Mainnet is refused at ingestion AND install.
    let bad_ver = signed_manifest(9, &p0, &[1, 2], next_build, frozen_ver + 1, None);
    let err = node
        .ingest_manifest(&bad_ver.to_manifest_text(), 5)
        .unwrap_err();
    assert!(
        err.contains("frozen Mainnet protocol") || err.contains("protocol_version"),
        "{err}"
    );
    assert_eq!(
        node.check_release_installable(&bad_ver, 5, &mainnet_rules),
        Err(ReleaseInstallRefused::FrozenMainnetProtocolVersionChange)
    );

    // 2. A maintenance release preserving `protocol_version == max_known_version()` is accepted.
    let good = signed_manifest(9, &p0, &[1, 2], next_build + 1, frozen_ver, None);
    assert_eq!(node.ingest_manifest(&good.to_manifest_text(), 5), Ok(true));
    let staged = dir.join("staged-bin");
    fs::write(&staged, b"bin").unwrap();
    node.staged_verified_exes.insert(next_build + 1, staged);
    node.pass_safeguards_for_test(next_build + 1, 5);

    // 3. In Phase 2 (`ReleaseAuthorityPhase::Network`), an EMPTY compute window MUST fail closed
    //    with `IncompleteComputeWindow` (never failing open!).
    node.adopt_ledger_handover(Some(100));
    assert!(matches!(
        node.release_phase(),
        ReleaseAuthorityPhase::Network { .. }
    ));
    assert!(!node.compute_window().covers_full_window());
    assert_eq!(
        node.check_release_installable(&good, 200, &mainnet_rules),
        Err(ReleaseInstallRefused::IncompleteComputeWindow)
    );
    assert!(node.ready_to_apply(200, &mainnet_rules, &[]).is_none());

    // 4. Candidate `--constitution-report` adding a Mainnet rule or PauseModule entry is rejected.
    let own = constitution::node_money_report(&Hash32([0x42; 32]));
    assert!(
        constitution::check_frozen_mainnet_constitution_report(&own, &own, NetworkProfile::Mainnet)
            .is_ok()
    );
    let mut mutated = own.clone();
    mutated.push("rule mainnet 1 activation=pause_module".to_owned());
    let err = constitution::check_frozen_mainnet_constitution_report(
        &own,
        &mutated,
        NetworkProfile::Mainnet,
    )
    .unwrap_err();
    assert!(err.contains("frozen mainnet protocol"), "{err}");

    let _ = fs::remove_dir_all(&dir);
}

/// WAL Audit C-9: Unauthenticated `peers_ahead` peer `Hello` counts NEVER bypass
/// `AutoUpdateMode::LockedIn`.
#[test]
fn locked_in_mode_rejects_unauthenticated_peers_ahead_bypass() {
    let dir = scratch("c9_no_peers_ahead_bypass");
    let p0 = policy(2, &[1, 2, 3]);
    let root = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let dev_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let higher_ver = dev_rules.max_known_version() + 1;
    let build = xcr_primitives::BUILD_NUMBER + 20;

    let mut node = NodeSwarmUpdater::open(
        dir.clone(),
        Address([2; 32]),
        AutoUpdateMode::LockedIn,
        root,
    )
    .with_network(NetworkProfile::LocalDevnet);

    let target = PlatformTarget::current().unwrap_or_else(other_target);
    let payload = [build as u8; 4_096];
    let art = NodeBinaryArtifact::from_binary(target, &payload, None).unwrap();
    let (mut m, _) = NodeReleaseManifest::sign(
        &[9u8; 32],
        format!("0.9.{build}.0"),
        build,
        higher_ver,
        0,
        None,
        0,
        "audit test",
        vec![art],
    )
    .unwrap();
    let auth = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let digest = m.authority_signing_digest();
    let shares: Vec<_> = [1u8, 2]
        .iter()
        .map(|s| p0.sign_share(&mut member(*s), digest.as_bytes()).unwrap())
        .collect();
    let sig = p0.combine(&shares, digest.as_bytes()).unwrap();
    assert!(m.attach_authority_signature(&auth, &sig));
    assert_eq!(node.ingest_manifest(&m.to_manifest_text(), 5), Ok(true));
    let staged = dir.join("staged-locked");
    fs::write(&staged, payload).unwrap();
    node.staged_verified_exes.insert(build, staged);
    node.pass_safeguards_for_test(build, 1_500);
    node.on_epoch_sealed(6, &[(Address([9; 32]), 10)], None);

    // 100 Sybil peers all claiming `max_v >= higher_ver` MUST NOT bypass `LockedIn`!
    let sybil_hellos: Vec<(u16, u16, u64)> =
        (0..100).map(|_| (higher_ver, higher_ver, build)).collect();
    assert!(
        node.ready_to_apply(10_000, &dev_rules, &sybil_hellos)
            .is_none(),
        "unauthenticated peers_ahead must never bypass AutoUpdateMode::LockedIn"
    );

    // Only a genuine locked upcoming rule (or signed `required_by_epoch`) allows `LockedIn`.
    let with_upcoming = dev_rules
        .clone()
        .with_local_test_activation(EpochId(20_000), |r| r.min_base_fee_bits += 1)
        .unwrap();
    assert!(
        node.ready_to_apply(10_000, &with_upcoming, &sybil_hellos)
            .is_some()
    );

    let _ = fs::remove_dir_all(&dir);
}

/// WAL Audit C-10: `releases/signals/` uses ONE bounded compact `.log` file per tracked digest
/// instead of creating individual `<signer>.txt` files, and reloads cleanly across restarts.
#[test]
fn compact_signal_store_uses_one_log_per_digest_and_reloads_cleanly() {
    let dir = scratch("c10_compact_signals");
    let p0 = policy(2, &[1, 2, 3]);
    let root = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let rules = ReleaseHandoverRules {
        window_epochs: 5,
        grace_epochs: 10,
    };

    let mut miners: Vec<Keypair> = (1..=25u8)
        .map(|s| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [s; 32]))
        .collect();
    let shares: Vec<(Address, u64)> = miners.iter().map(|m| (m.address(), 4)).collect();

    let mut node =
        NodeSwarmUpdater::open(dir.clone(), Address([3; 32]), AutoUpdateMode::Eager, root)
            .with_handover_rules(rules);
    for ep in 1..=5 {
        node.on_epoch_sealed(ep, &shares, None);
    }

    let build_hash = Hash32([0xAA; 32]);
    let source = Hash32([0xBB; 32]);
    let toolchain = Hash32([0xCC; 32]);
    for miner in &mut miners {
        let sig = ReleaseBuildSignal::sign(miner, build_hash, source, toolchain)
            .unwrap()
            .to_text();
        assert_eq!(node.ingest_build_signal(&sig), Ok(true));
    }

    let signals_dir = dir.join("releases").join("signals");
    let entries: Vec<_> = fs::read_dir(&signals_dir)
        .unwrap()
        .map(|e| e.unwrap())
        .collect();
    assert_eq!(
        entries.len(),
        1,
        "25 miner signals must be stored in 1 compact digest log file, not 25 files"
    );
    assert!(
        entries[0].path().is_file()
            && entries[0].path().extension().and_then(|e| e.to_str()) == Some("log")
    );

    // Restarting the node reloads all 25 signals from the single compact log.
    drop(node);
    let restarted =
        NodeSwarmUpdater::open(dir.clone(), Address([3; 32]), AutoUpdateMode::Eager, root)
            .with_handover_rules(rules);
    assert!(restarted.signals.is_backed(
        &build_hash,
        &restarted.compute_window().weights(),
        restarted.compute_window().total_weight()
    ));

    let _ = fs::remove_dir_all(&dir);
}

/// WAL Audit C-10: Hard 2-build cache cap is enforced on BOTH write AND startup reload.
#[test]
fn cached_binaries_enforce_hard_two_build_cap_on_write_and_startup_reload() {
    let dir = scratch("c10_two_build_cap");
    let seed = [0x44; 32];
    let authority = ReleaseAuthority::single_signer(&seed);
    let target = other_target();

    let mut node = NodeSwarmUpdater::open(
        dir.clone(),
        Address([4; 32]),
        AutoUpdateMode::StageOnly,
        authority,
    );

    let base = xcr_primitives::BUILD_NUMBER + 100;
    for offset in 0..4u64 {
        let b = base + offset;
        let payload = vec![(0x10 + offset) as u8; 40_000];
        let art = NodeBinaryArtifact::from_binary(target, &payload, None).unwrap();
        let (m, _) = NodeReleaseManifest::sign(
            &seed,
            format!("0.9.{b}.0"),
            b,
            1,
            0,
            None,
            0,
            "cap test",
            vec![art.clone()],
        )
        .unwrap();
        node.ingest_manifest(&m.to_manifest_text(), 1).unwrap();
        node.finalize_assembled_binary(b, target, &art, payload)
            .unwrap();
    }

    // Only the 2 highest builds remain cached in RAM and on disk.
    let cached_builds: BTreeSet<u64> = node.seeded_binaries.keys().map(|(b, _)| *b).collect();
    assert_eq!(cached_builds, BTreeSet::from([base + 2, base + 3]));
    let bin_name = NodeSwarmUpdater::binary_file_name(target);
    assert!(!node.build_dir(base).join(&bin_name).exists());
    assert!(!node.build_dir(base + 1).join(&bin_name).exists());
    assert!(node.build_dir(base + 2).join(&bin_name).exists());
    assert!(node.build_dir(base + 3).join(&bin_name).exists());

    // Simulate 2 extra older cached binaries re-appearing on disk before restart: startup reload
    // MUST load at most 2 builds into RAM and prune the older cached binary files from disk.
    for offset in 0..2u64 {
        let b = base + offset;
        let payload = vec![(0x10 + offset) as u8; 40_000];
        fs::write(node.build_dir(b).join(&bin_name), &payload).unwrap();
    }
    drop(node);

    let reloaded = NodeSwarmUpdater::open(
        dir.clone(),
        Address([4; 32]),
        AutoUpdateMode::StageOnly,
        authority,
    );
    let reloaded_builds: BTreeSet<u64> = reloaded.seeded_binaries.keys().map(|(b, _)| *b).collect();
    assert_eq!(reloaded_builds, BTreeSet::from([base + 2, base + 3]));
    assert!(!reloaded.build_dir(base).join(&bin_name).exists());
    assert!(!reloaded.build_dir(base + 1).join(&bin_name).exists());

    let _ = fs::remove_dir_all(&dir);
}

/// WAL Audit C-10: `serve_chunk` enforces per-peer & global rate limits, corrupt/stalled peers
/// are penalized and rotated away from, and partial-progress stalls still arm HTTPS fallback.
#[test]
fn serve_chunk_rate_limits_and_bad_peer_rotation_and_stall_https_fallback() {
    let dir = scratch("c10_rate_limit_and_rotation");
    let seed = [0x45; 32];
    let authority = ReleaseAuthority::single_signer(&seed);
    let target = other_target();
    let payload = vec![0x5A; 100_000]; // 4 chunks
    let art = NodeBinaryArtifact::from_binary(
        target,
        &payload,
        Some("https://releases.credits.example/node.bin".to_owned()),
    )
    .unwrap();
    let tree = BinaryChunkTree::build(&payload).unwrap();
    let b = xcr_primitives::BUILD_NUMBER + 200;

    let mut seeder = NodeSwarmUpdater::open(
        dir.join("seeder"),
        Address([5; 32]),
        AutoUpdateMode::StageOnly,
        authority,
    );
    seeder
        .finalize_assembled_binary(b, target, &art, payload.clone())
        .unwrap();

    // 1. Per-peer cap (`MAX_CHUNKS_SERVED_PER_PEER_PER_SEC = 8` chunks/s):
    let peer_a: SocketAddr = "127.0.0.1:20001".parse().unwrap();
    for _ in 0..MAX_CHUNKS_SERVED_PER_PEER_PER_SEC {
        assert!(seeder.serve_chunk(peer_a, b, target.as_str(), 0).is_some());
    }
    assert!(
        seeder.serve_chunk(peer_a, b, target.as_str(), 0).is_none(),
        "per-peer rate limit must block chunk amplification"
    );

    // 2. Global cap (`MAX_CHUNKS_SERVED_GLOBAL_PER_SEC = 64` chunks/s across peers):
    let mut served_total = MAX_CHUNKS_SERVED_PER_PEER_PER_SEC;
    for port in 20_002u16..20_030 {
        let p = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        for _ in 0..MAX_CHUNKS_SERVED_PER_PEER_PER_SEC {
            if seeder.serve_chunk(p, b, target.as_str(), 0).is_some() {
                served_total += 1;
            }
        }
    }
    assert_eq!(served_total, MAX_CHUNKS_SERVED_GLOBAL_PER_SEC);

    // 3. Bad peer rotation on corrupted chunk + stall HTTPS fallback after partial progress:
    let mut leecher = NodeSwarmUpdater::open(
        dir.join("leecher"),
        Address([6; 32]),
        AutoUpdateMode::StageOnly,
        authority,
    );
    let (leech_manifest, _) = NodeReleaseManifest::sign(
        &seed,
        format!("0.9.{b}.0"),
        b,
        1,
        0,
        None,
        0,
        "leecher test",
        vec![art.clone()],
    )
    .unwrap();
    let now = Instant::now();
    leecher.active_download =
        ActiveSwarmDownload::from_manifest(&leech_manifest, &authority, target, now);
    let bad_peer: SocketAddr = "127.0.0.1:21001".parse().unwrap();
    let good_peer: SocketAddr = "127.0.0.1:21002".parse().unwrap();

    // Corrupt chunk 0 from `bad_peer` penalizes `bad_peer`.
    assert!(
        leecher
            .ingest_p2p_chunk_from(
                Some(bad_peer),
                b,
                target.as_str(),
                0,
                tree.total_chunks(),
                vec![0xFF; NODE_RELEASE_CHUNK_BYTES],
                vec![],
            )
            .is_err()
    );
    let reqs = leecher.poll_swarm_requests(&[(bad_peer, b), (good_peer, b)]);
    assert!(!reqs.is_empty());
    assert!(
        reqs.iter().all(|(peer, _)| *peer == good_peer),
        "all requests must rotate away from penalized bad_peer: {reqs:?}"
    );

    // At t = 11s (`[S3-08]`), HTTPS fallback MUST stay suppressed (no 1B-node 10s thundering herd!),
    // even when 1 chunk succeeded and peers are silent. Once this node's own staggered wave delay
    // AND randomized stall window expire with zero healthy peers advertising missing chunks,
    // HTTPS fallback DOES arm (still defeating permanent 1-chunk trickle eclipse!).
    let chunk0 = payload[..NODE_RELEASE_CHUNK_BYTES].to_vec();
    assert_eq!(
        leecher.ingest_p2p_chunk_from(
            Some(good_peer),
            b,
            target.as_str(),
            0,
            tree.total_chunks(),
            chunk0,
            tree.prove(0).unwrap(),
        ),
        Ok(false)
    );
    let dl = leecher.active_download.as_mut().unwrap();
    assert_eq!(dl.assembler.received_chunks(), 1);
    assert_eq!(dl.relay_chunks.len(), 1);
    let started_at = dl.started_at;
    let progress_at = dl.last_progress_at;
    let sched = dl.https_schedule;
    // Point curl at a non-existent binary so no network call occurs; we only assert fallback timing.
    leecher.curl_program = dir.join("no-such-curl").into_os_string();
    let _ = leecher.poll_swarm_requests_at(&[], progress_at + Duration::from_secs(11));
    assert!(
        !leecher.active_download.as_ref().unwrap().https_attempted,
        "HTTPS fallback must NOT fire at t = 11s (defeats 1B-node thundering herd)"
    );
    let past_wave_and_stall = started_at.max(progress_at)
        + sched.wave_delay.max(sched.stall_window)
        + Duration::from_secs(1);
    let _ = leecher.poll_swarm_requests_at(&[], past_wave_and_stall);
    assert!(
        leecher.active_download.as_ref().unwrap().https_attempted,
        "HTTPS fallback must trigger once node's staggered wave delay and stall window elapse"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// WAL Audit H-3: Concurrent stdout + stderr draining prevents OS pipe-buffer deadlock even when
/// a child process emits > 256 KiB to BOTH stdout and stderr before exiting.
#[test]
fn self_check_pipe_draining_never_deadlocks_on_large_stdout_and_stderr() {
    #[cfg(windows)]
    let (program, args): (PathBuf, Vec<&str>) = (
        PathBuf::from("powershell.exe"),
        vec![
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::Error.Write(('E' * 262144)); [Console]::Out.Write(('O' * 262144)); [Console]::Out.WriteLine(); [Console]::Out.WriteLine('SELF_CHECK_OK 0.9.1 1')",
        ],
    );
    #[cfg(unix)]
    let (program, args): (PathBuf, Vec<&str>) = (
        PathBuf::from("/bin/sh"),
        vec![
            "-c",
            "head -c 262144 /dev/zero | tr '\\0' 'E' >&2; head -c 262144 /dev/zero | tr '\\0' 'O'; printf '\\nSELF_CHECK_OK 0.9.1 1\\n'",
        ],
    );

    let started = Instant::now();
    let out = constitution::run_bounded_raw(
        &program,
        &args,
        Duration::from_secs(10),
        constitution::MAX_CHILD_STDOUT_BYTES,
        constitution::MAX_CHILD_STDERR_BYTES,
    )
    .expect("large stdout+stderr child must not deadlock on OS pipe buffers");
    assert!(out.status.success(), "status={:?}", out.status);
    assert!(
        started.elapsed() < Duration::from_secs(9),
        "took {:?}",
        started.elapsed()
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("SELF_CHECK_OK 0.9.1 1"));
    assert_eq!(
        out.stderr.len() as u64,
        constitution::MAX_CHILD_STDERR_BYTES
    );
}

/// WAL Audit H-4: `https_fallback` enforces `-q`, `--noproxy *`, `--proto =https`,
/// `--max-redirs 0`, pre-resolves DNS to reject private/loopback/link-local/NAT64/metadata IPs,
/// and enforces a hard streaming byte cap.
#[test]
fn https_fallback_rejects_ssrf_nat64_metadata_rebinding_and_oversized_streams() {
    assert_eq!(https_fallback::CURL_SAFE_HTTPS_FLAGS[0], "-q");
    assert!(
        https_fallback::CURL_SAFE_HTTPS_FLAGS
            .windows(2)
            .any(|w| w == ["--noproxy", "*"])
    );
    assert!(
        https_fallback::CURL_SAFE_HTTPS_FLAGS
            .windows(2)
            .any(|w| w == ["--proto", "=https"])
    );
    assert!(
        https_fallback::CURL_SAFE_HTTPS_FLAGS
            .windows(2)
            .any(|w| w == ["--max-redirs", "0"])
    );

    // Reject NAT64, cloud metadata, SIIT, Teredo, 6to4-loopback, CGNAT, and `.internal` URLs.
    for bad_url in [
        "https://[64:ff9b::127.0.0.1]/node.bin",
        "https://[64:ff9b::169.254.169.254]/node.bin",
        "https://[64:ff9b:1::1]/node.bin",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://[::ffff:0:0:0]/node.bin",
        "https://[2001::1]/node.bin",
        "https://[2002:7f00:1::1]/node.bin",
        "https://100.64.0.1/node.bin",
        "https://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
    ] {
        assert!(
            !https_fallback::https_url_is_acceptable(bad_url),
            "expected SSRF/NAT64/metadata URL to be rejected: {bad_url}"
        );
    }

    // DNS rebinding / split-DNS check: a public hostname resolving to ANY non-public IP is rejected!
    let public_v6: IpAddr = "2001:db8::1".parse().unwrap();
    for bad_ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        "64:ff9b::7f00:1".parse().unwrap(),
        "64:ff9b:1::1".parse().unwrap(),
        "fd00:ec2::254".parse().unwrap(),
        "fe80::1".parse().unwrap(),
    ] {
        let err = https_fallback::resolve_and_pin_public_ip_with(
            "https://rebind.example.org/node.bin",
            |_, port| {
                Ok(vec![
                    SocketAddr::new(public_v6, port),
                    SocketAddr::new(bad_ip, port),
                ])
            },
        )
        .unwrap_err();
        assert!(err.contains("non-public IP"), "{bad_ip}: {err}");
    }

    // Valid public IP pins cleanly with bracketed IPv6 `--resolve` formatting.
    let (host, port, pinned) = https_fallback::resolve_and_pin_public_ip_with(
        "https://releases.credits.example/node.bin",
        |_, p| Ok(vec![SocketAddr::new(public_v6, p)]),
    )
    .unwrap();
    assert_eq!(
        (host.as_str(), port, pinned),
        ("releases.credits.example", 443, public_v6)
    );
    assert_eq!(
        https_fallback::format_curl_resolve_arg(&host, port, pinned),
        "releases.credits.example:443:[2001:db8::1]"
    );
}

/// WAL Audit H-4: `HttpsFetch` stream-reads stdout under a hard byte cap and aborts immediately
/// when a chunked/oversized stream exceeds `max_bytes`.
#[test]
fn https_fallback_aborts_oversized_chunked_stream() {
    let dir = scratch("h4_oversized_stream");
    #[cfg(windows)]
    let fake_curl = {
        let p = dir.join("fake-curl.cmd");
        let line = "X".repeat(200);
        let mut script = String::from("@echo off\r\n");
        for _ in 0..30 {
            script.push_str(&format!("echo {line}\r\n"));
        }
        fs::write(&p, script).unwrap();
        p
    };
    #[cfg(unix)]
    let fake_curl = {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join("fake-curl.sh");
        fs::write(&p, "#!/bin/sh\nhead -c 8192 /dev/zero | tr '\\0' 'X'\n").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    };

    let pinned: IpAddr = "2001:db8::1".parse().unwrap();
    let fetch = https_fallback::HttpsFetch::start(
        fake_curl.into_os_string(),
        "https://releases.credits.example/node.bin".to_owned(),
        1024,
        Some(pinned),
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let outcome = loop {
        if let Some(res) = fetch.poll() {
            break res;
        }
        assert!(Instant::now() < deadline, "timed out waiting for fake curl");
        std::thread::sleep(Duration::from_millis(10));
    };
    let err = outcome.unwrap_err();
    assert!(
        err.contains("larger than the signed binary"),
        "expected hard streaming byte cap error, got: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// WAL Audit C-10: `finalize_assembled_binary` offloads local `--self-check` + `--constitution-report`
/// onto a background worker thread so it never stalls the node's main consensus loop.
#[test]
fn finalize_assembled_binary_offloads_preflight_to_background_thread() {
    let Some(local_target) = PlatformTarget::current() else {
        return;
    };
    let dir = scratch("c10_async_preflight");
    let seed = [0x48; 32];
    let authority = ReleaseAuthority::single_signer(&seed);
    let build = xcr_primitives::BUILD_NUMBER + 300;
    let payload = vec![0x5Au8; 4096];
    let art = NodeBinaryArtifact::from_binary(local_target, &payload, None).unwrap();

    let mut node = NodeSwarmUpdater::open(
        dir.clone(),
        Address([7; 32]),
        AutoUpdateMode::Eager,
        authority,
    );

    let started = Instant::now();
    let msg = node
        .finalize_assembled_binary(build, local_target, &art, payload)
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "finalize_assembled_binary must return promptly without blocking main loop"
    );
    assert!(msg.contains("background"), "{msg}");
    assert!(node.has_pending_preflight());

    // Fake bytes are not a valid executable, so background preflight cleanly rejects and clears.
    let res = node
        .wait_pending_preflight()
        .expect("background preflight must produce a result");
    assert!(res.is_err());
    assert!(!node.has_pending_preflight());
    assert!(!node.staged_verified_exes.contains_key(&build));

    let _ = fs::remove_dir_all(&dir);
}

/// WAL Audit H-2: `health` distinguishes transient network silence (cooldown retry, bounded
/// escalation) from local degradation (immediate permanent blacklist) without arithmetic overflow.
#[test]
fn health_rollback_cooldown_and_escalation_work_safely() {
    let dir = scratch("h2_rollback_cooldown");
    let seed = [0x49; 32];
    let authority = ReleaseAuthority::single_signer(&seed);
    let node = NodeSwarmUpdater::open(
        dir.clone(),
        Address([9; 32]),
        AutoUpdateMode::Eager,
        authority,
    );
    let build = 999_u64;
    let watch = health::HealthWatch {
        previous_build: build - 1,
        build,
        seal_ms: Some(1_000),
        confirm_ms: Some(500),
        until_epoch: 100,
    };
    let mut meter = health::HealthMeter::default();

    // Zero peers + no seals suppresses rollback altogether (local ISP outage).
    assert!(
        health::assess_rollback_with_peers(
            &watch,
            &meter,
            &[],
            health::NO_SEAL_ROLLBACK + Duration::from_secs(1),
            0,
        )
        .is_none()
    );

    // Connected peers + no seals = transient network silence (eligible for cooldown retry).
    let silence = health::assess_rollback_with_peers(
        &watch,
        &meter,
        &[],
        health::NO_SEAL_ROLLBACK + Duration::from_secs(1),
        4,
    )
    .expect("must trigger rollback on prolonged silence with connected peers");
    assert_eq!(
        silence.cause,
        health::RollbackCause::TransientNetworkSilence
    );

    // Clear slowdown on confirmations (including extreme u64 values without overflow!) = local degradation.
    let extreme_confs = vec![u64::MAX / 2; 20];
    let local_decision = health::assess_rollback_with_peers(
        &watch,
        &meter,
        &extreme_confs,
        Duration::from_secs(1),
        4,
    )
    .expect("slow confirmations must trigger local degradation rollback without overflow");
    assert_eq!(
        local_decision.cause,
        health::RollbackCause::LocalDegradation
    );

    // Also exercise seal slowdown path without overflow.
    let mut t = Instant::now();
    for _ in 0..=health::HEALTH_SAMPLE {
        meter.on_seal(t);
        t += Duration::from_secs(60);
    }
    let slow_seal =
        health::assess_rollback_with_peers(&watch, &meter, &[], Duration::from_secs(1), 4)
            .expect("slow seals must trigger local degradation");
    assert_eq!(slow_seal.cause, health::RollbackCause::LocalDegradation);

    // Recording a transient silence rollback temporarily blocks during cooldown, then retries!
    let t0 = 1_700_000_000_u64;
    node.record_rollback_entry_at(build, health::RollbackCause::TransientNetworkSilence, t0)
        .unwrap();
    assert!(node.rolled_back_builds_at(t0 + 60).contains(&build));
    assert!(
        !node
            .rolled_back_builds_at(t0 + health::NETWORK_SILENCE_RETRY_COOLDOWN_SECS + 1)
            .contains(&build),
        "transient network silence must allow retry after cooldown"
    );

    // Repeating transient failures up to MAX_NETWORK_SILENCE_ROLLBACKS escalates to permanent.
    for i in 1..health::MAX_NETWORK_SILENCE_ROLLBACKS {
        node.record_rollback_entry_at(
            build,
            health::RollbackCause::TransientNetworkSilence,
            t0 + u64::from(i) * (health::NETWORK_SILENCE_RETRY_COOLDOWN_SECS + 10),
        )
        .unwrap();
    }
    assert!(
        node.rolled_back_builds_at(u64::MAX - 10).contains(&build),
        "repeated silence rollbacks must escalate to permanent blacklist"
    );

    // Local degradation is permanently blacklisted immediately.
    let bad_build = 1000_u64;
    node.record_rollback_entry_at(bad_build, health::RollbackCause::LocalDegradation, t0)
        .unwrap();
    assert!(
        node.rolled_back_builds_at(u64::MAX - 10)
            .contains(&bad_build)
    );

    let _ = fs::remove_dir_all(&dir);
}

/// WAL Audit C-9 & M-2: Pre-sunset founder policy rotation survives restart via
/// `ReleaseAuthorityChain::rebuild_at_epoch`, and stale `handover.txt` is cleaned up when
/// backing drops so stale `backed=` entries cannot resurrect on restart.
#[test]
fn handover_rebuilds_founder_rotation_at_epoch_and_clears_stale_handover_file() {
    let dir = scratch("m2_handover_reload");
    let founder_seed = [0x47; 32];
    let founder = ReleaseAuthority::single_signer(&founder_seed);
    let p1 = policy(2, &[1, 2, 3]);

    let mut node = NodeSwarmUpdater::open(
        dir.clone(),
        Address([8; 32]),
        AutoUpdateMode::Eager,
        founder,
    );
    let mut rot =
        ReleasePolicyRotation::draft(founder, classical(8), p1.clone(), "handover").unwrap();
    assert!(rot.sign_as_single_signer(&founder_seed));
    assert_eq!(node.ingest_release_document(&rot.to_text(), 42), Ok(true));
    let expected_head = *node.current_release_authority();
    assert_ne!(expected_head, founder);
    drop(node);

    // Restarting must rebuild the pre-sunset founder rotation using `rebuild_at_epoch(42)`!
    let reloaded = NodeSwarmUpdater::open(
        dir.clone(),
        Address([8; 32]),
        AutoUpdateMode::Eager,
        founder,
    );
    assert_eq!(*reloaded.current_release_authority(), expected_head);

    // Stale `backed=` entry in `handover.txt` with an empty compute window is pruned on reload.
    let stale_dir = scratch("m2_stale_handover");
    fs::create_dir_all(stale_dir.join("releases")).unwrap();
    let stale_hash = Hash32([0x99; 32]);
    fs::write(
        stale_dir.join("releases").join("handover.txt"),
        format!("backed={} 10\n", stale_hash.to_hex()),
    )
    .unwrap();
    let fresh = NodeSwarmUpdater::open(
        stale_dir.clone(),
        Address([9; 32]),
        AutoUpdateMode::Eager,
        founder,
    );
    assert!(fresh.backed_since.is_empty());
    assert!(
        !stale_dir.join("releases").join("handover.txt").exists(),
        "stale handover.txt must be deleted once backed_since clears"
    );

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&stale_dir);
}

/// End-to-end 5-gate `authorize_binary_swap` + `install_authorized_executable` integration test:
/// proves that `NodeSwarmUpdater::authorize_swap` and `ready_to_apply_authorized` delegate all 5
/// gates to `xcr_wire_protocol::update_machine::authorize_binary_swap`, refuse swap when any gate
/// fails, and install verified bytes atomically once all 5 gates pass.
#[test]
fn five_gate_authorize_swap_and_install_authorized_executable_enforce_every_protocol_gate() {
    let Some(target) = PlatformTarget::current() else {
        return;
    };
    let dir = scratch("five_gate_authorize_swap");
    let rel_seed = [0x67; 32];
    let authority = ReleaseAuthority::single_signer(&rel_seed);
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let proto_ver = rules.max_known_version();
    let build = xcr_primitives::BUILD_NUMBER + 77;
    let payload = vec![0x7c; NODE_RELEASE_CHUNK_BYTES + 1_024];
    let art = NodeBinaryArtifact::from_binary(target, &payload, None).unwrap();
    let tree = BinaryChunkTree::build(&payload).unwrap();
    let (manifest, _) = NodeReleaseManifest::sign(
        &rel_seed,
        format!("0.9.{build}.0"),
        build,
        proto_ver,
        1,
        Some(120),
        10,
        "five-gate swap test",
        vec![art],
    )
    .unwrap();

    let mut updater = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x55; 32]),
        AutoUpdateMode::Canary,
        authority,
    )
    .with_network(NetworkProfile::LocalDevnet);
    assert_eq!(
        updater.ingest_manifest(&manifest.to_manifest_text(), 10),
        Ok(true)
    );

    // Populate Gate 3 (`SwarmChunkAssembler`), Gate 4 (`--self-check`), and Gate 5
    // (`--constitution-report` + `--shadow-replay` transcript).
    let assembler = super::swarm_chunks::build_completed_assembler(
        &manifest, &authority, target, &payload, &tree,
    )
    .expect("completed assembler");
    updater
        .verified_assemblers
        .insert((build, target), assembler);
    let staged_path = dir.join("staged-node.bin");
    fs::write(&staged_path, &payload).unwrap();
    updater
        .staged_verified_exes
        .insert(build, staged_path.clone());

    let self_check_stdout =
        xcr_wire_protocol::update_abi::format_self_check_ok(&manifest.version, build);
    let challenge = Hash32([0x33; 32]);
    let constitution_lines = super::constitution::node_money_report(&challenge);
    updater
        .record_preflight_evidence(
            build,
            self_check_stdout,
            challenge,
            constitution_lines.clone(),
            constitution_lines,
        )
        .unwrap();

    let mut expected_checkpoints = Vec::new();
    let mut observed_shadow_lines = vec![xcr_wire_protocol::update_abi::format_shadow_alive(1)];
    for i in 0..super::shadow::MIN_SHADOW_SEALS {
        let cp = xcr_wire_protocol::update_abi::ShadowCheckpointLine {
            epoch: 11 + i,
            state_root: Hash32([i as u8; 32]),
            circulating_bits: 1_000_000 + u128::from(i),
            burned_bits: 100,
            pool_bits: 50_000,
            pockets_bits: 900_000,
            stealth_bits: 50_000,
            archived_bits: 0,
        };
        observed_shadow_lines.push(xcr_wire_protocol::update_abi::format_shadow_checkpoint(&cp));
        expected_checkpoints.push(cp);
    }
    updater.safeguards.shadow_transcripts.insert(
        build,
        super::shadow::ShadowTranscript {
            expected_checkpoints,
            observed_shadow_lines,
            conduct: TrialConductGate::default(),
        },
    );

    // Before notice period (shadow pass), Gate 2 refuses authorization.
    assert!(matches!(
        updater.authorize_swap(build, 10, &rules),
        Err(SwapAuthorizationError::RolloutGateNotSatisfied(
            RolloutGateRefused::NoticePeriodNotElapsed { .. }
        ))
    ));
    assert!(updater.ready_to_apply_authorized(10, &rules, &[]).is_none());

    // After shadow passes at epoch 70 (10 + 60 required seals), determine this node's exact
    // deterministic unlock epoch (converting seconds -> epochs via `EPOCH_SECS`).
    updater.pass_safeguards_for_test(build, 70);
    let schedule = updater
        .rollout_gate_for(&manifest, 70)
        .schedule_for_node(&Address([0x55; 32]), &manifest.reproducible_build_hash())
        .unwrap();
    let unlock_epoch = schedule.unlock_unix.div_ceil(EPOCH_SECS);
    if unlock_epoch > 70 {
        assert!(matches!(
            updater.authorize_swap(build, unlock_epoch - 1, &rules),
            Err(SwapAuthorizationError::RolloutGateNotSatisfied(
                RolloutGateRefused::RolloutWaveNotOpen { .. }
            ))
        ));
    }

    // At unlock epoch, all 5 gates pass and mint the sealed `MaySwapBinary` token.
    let (ready_path, ready_manifest, token) = updater
        .ready_to_apply_authorized(unlock_epoch, &rules, &[])
        .expect("all 5 gates must pass at unlock epoch");
    assert_eq!(ready_path, staged_path);
    assert_eq!(ready_manifest.build_number, build);
    assert_eq!(token.build_number(), build);
    assert_eq!(token.verified_bytes(), payload.as_slice());

    // Install verified bytes atomically via `install_authorized_executable`.
    let live_exe = dir.join("xcr-node.exe");
    fs::write(&live_exe, b"OLD-NODE-IMAGE").unwrap();
    let installed = install_authorized_executable(&token, &live_exe, &dir).unwrap();
    assert_eq!(installed, live_exe);
    assert_eq!(fs::read(&live_exe).unwrap(), payload);
    assert_eq!(
        fs::read(dir.join("xcr-node.exe.prev")).unwrap(),
        b"OLD-NODE-IMAGE"
    );

    // Corrupting Gate 5 (unhealthy TrialConductGate) causes `authorize_swap` and `ready_to_apply`
    // to refuse the swap immediately!
    updater
        .safeguards
        .shadow_transcripts
        .get_mut(&build)
        .unwrap()
        .conduct
        .record_money_rule_broken();
    assert!(matches!(
        updater.authorize_swap(build, unlock_epoch, &rules),
        Err(SwapAuthorizationError::TrialConductNotHealthy(
            TrialVerdict::Rollback(TrialRollbackReason::MoneyRuleBroken)
        ))
    ));
    assert!(updater.ready_to_apply(unlock_epoch, &rules, &[]).is_none());

    let _ = fs::remove_dir_all(&dir);
}

fn test_certified_seal_header(
    chain: &xcr_primitives::ChainDomain,
    epoch: u64,
    extensions: Vec<u8>,
) -> (
    xcr_consensus::QuorumCommittee,
    xcr_wire_protocol::p2p::SealHeader,
    xcr_consensus::SealCertificate,
) {
    let mut vals: Vec<Keypair> = (1..=3u8)
        .map(|i| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x60 + i; 32]))
        .collect();
    let members: Vec<xcr_consensus::QuorumMember> = vals
        .iter()
        .map(|k| xcr_consensus::QuorumMember {
            address: k.address(),
            public_key: k.public_key(),
            weight: 100,
            wan_rtt_ms: 10,
        })
        .collect();
    let mut committee = xcr_consensus::QuorumCommittee::new(EpochId(epoch), members);
    for k in &vals {
        let bundle = k.hybrid_key_bundle().expect("hybrid validator bundle");
        assert!(committee.attach_key_bundle(bundle));
    }
    let header = xcr_wire_protocol::p2p::SealHeader {
        epoch: EpochId(epoch),
        extensions,
        ..xcr_wire_protocol::p2p::SealHeader::default()
    };
    let seal_id = PreSunsetAnchor::seal_header_id(chain, &header);
    let mut precommits = Vec::new();
    for k in &mut vals {
        let msg = xcr_consensus::seal_vote_signing_bytes(
            chain,
            EpochId(epoch),
            0,
            xcr_consensus::SealVoteKind::Precommit,
            Some(seal_id),
            Hash32::ZERO,
            None,
            None,
        );
        let sig = k.sign(&msg);
        precommits.push(xcr_consensus::SealPrecommit {
            validator: k.address(),
            state_root: Hash32::ZERO,
            signature: sig.to_bytes(),
            reported_unix: None,
            wide_state_commitment: None,
        });
    }
    let cert = xcr_consensus::SealCertificate {
        epoch: EpochId(epoch),
        round: 0,
        seal_id,
        precommits,
    };
    (committee, header, cert)
}

/// Stress Audit `[S3-03]` & `P-C05`:
/// 1. A `founder -> M1` rotation signed with `draft_at_epoch` before Year 10 survives restarts at
///    Year 10 (`5,256,000`), Year 100 (`52,560,000`), and Year 1,000 (`525,600,000`) when backed
///    by a BFT-certified [`PreSunsetAnchor`] or finalized seal-anchored checkpoint (and fails
///    closed without an anchor once Year 10 is reached!).
/// 2. Extending the chain through **70 sequential rotations (`> MAX_RELEASE_POLICY_CHAIN = 64`)**
///    auto-compacts into `XCR_RELEASE_AUTHORITY_CHECKPOINT_V1` without ever hitting `ChainFull`,
///    and survives restarts + explicit `compact_and_anchor_authority_chain` verified via
///    `open_with_sealed_checkpoint` (`try_from_sealed_checkpoint`)!
#[test]
fn thousand_year_handover_survives_year10_100_1000_and_over_64_rotations() {
    let dir = scratch("s3_03_1000_year_handover");
    let founder_seed = [0xA1; 32];
    let founder = ReleaseAuthority::single_signer(&founder_seed);
    let chain_domain = NetworkProfile::Mainnet.chain_domain();

    let year_10 = xcr_release::FOUNDER_RELEASE_KEY_SUNSET_EPOCHS; // 5_256_000
    let year_100 = year_10 * 10; // 52_560_000
    let year_1000 = year_10 * 100; // 525_600_000

    let mut node = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x11; 32]),
        AutoUpdateMode::Eager,
        founder,
    );

    // Year 1 (epoch 100): founder -> M1 (`2-of-3` threshold policy) using signed `draft_at_epoch`.
    let m1_policy = policy(2, &[1, 2, 3]);
    let mut rot0 = ReleasePolicyRotation::draft_at_epoch(
        founder,
        classical(10),
        m1_policy.clone(),
        "Year 1 handover founder -> M1",
        100,
    )
    .unwrap();
    assert!(rot0.sign_as_single_signer(&founder_seed));
    assert_eq!(node.ingest_policy_rotation(&rot0.to_text(), 100), Ok(true));
    let m1_head = *node.current_release_authority();
    assert_ne!(m1_head, founder);
    assert!(m1_head.is_threshold());

    // Mint a BFT-certified pre-sunset on-chain seal committing to `rot0.signing_digest()`.
    let pre_sunset_ext = PreSunsetAnchor::extension_commitment(&rot0.signing_digest()).to_vec();
    let (pre_committee, pre_header, pre_cert) =
        test_certified_seal_header(&chain_domain, 100, pre_sunset_ext);
    let pre_anchor = PreSunsetAnchor {
        header: pre_header,
        certificate: pre_cert,
    };

    // Advance compute window to Year 10: unanchored restart MUST fail closed (`P-C05`), while
    // anchored restart via `open_with_pre_sunset_anchor` restores `m1_head` cleanly!
    node.record_sealed_epoch_work_tally(EpochReleaseWorkTally::new(year_10, 1_000, vec![]));
    drop(node);

    let unanchored = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x11; 32]),
        AutoUpdateMode::Eager,
        founder,
    );
    assert_eq!(
        *unanchored.current_release_authority(),
        founder,
        "P-C05: post-Year-10 restart without certified PreSunsetAnchor must fail closed"
    );
    drop(unanchored);

    let mut node = NodeSwarmUpdater::open_with_pre_sunset_anchor(
        dir.clone(),
        Address([0x11; 32]),
        AutoUpdateMode::Eager,
        founder,
        Some((&pre_anchor, &chain_domain, &pre_committee)),
    );
    assert_eq!(
        *node.current_release_authority(),
        m1_head,
        "Year-10 restart with certified PreSunsetAnchor must preserve founder -> M1"
    );

    // Perform 69 MORE sequential threshold rotations (70 total > MAX_RELEASE_POLICY_CHAIN = 64!),
    // rotating the classical key with distinct seeds across Year 10 -> Year 100 -> Year 1,000.
    // Every rotation is signed by all 3 members of `m1_policy` (`group_change_threshold(3) == 3`).
    let mut cur_head = m1_head;
    for step in 1..=69u64 {
        let ep = if step < 30 {
            year_10 + step * 10_000
        } else if step < 60 {
            year_100 + (step - 30) * 10_000
        } else {
            year_1000 + (step - 60) * 10_000
        };
        let next_classical_seed = (10u8).wrapping_add(step as u8);
        let mut rot = ReleasePolicyRotation::draft_at_epoch(
            cur_head,
            classical(next_classical_seed),
            m1_policy.clone(),
            &format!("century rotation #{step}"),
            ep,
        )
        .unwrap();
        let digest = rot.signing_digest();
        let shares: Vec<_> = [1u8, 2, 3]
            .iter()
            .map(|s| {
                m1_policy
                    .sign_share(&mut member(*s), digest.as_bytes())
                    .unwrap()
            })
            .collect();
        let sig = m1_policy.combine_at(&shares, digest.as_bytes(), 3).unwrap();
        assert!(rot.attach_authority_signature(&sig));
        assert_eq!(
            node.ingest_policy_rotation(&rot.to_text(), ep),
            Ok(true),
            "rotation #{step} (>64 must auto-compact without ChainFull)"
        );
        cur_head = *node.current_release_authority();
    }

    assert_eq!(node.authority_chain_total_rotations(), 70);
    assert_eq!(node.authority_chain_checkpoint().compacted_rotations, 6);
    let year_1000_head = cur_head;

    // Restart at Year 1,000+ (`525,690,000`) with certified `PreSunsetAnchor`: checkpointed chain
    // reloads identically!
    drop(node);
    let mut reloaded = NodeSwarmUpdater::open_with_pre_sunset_anchor(
        dir.clone(),
        Address([0x11; 32]),
        AutoUpdateMode::Eager,
        founder,
        Some((&pre_anchor, &chain_domain, &pre_committee)),
    );
    assert_eq!(*reloaded.current_release_authority(), year_1000_head);
    assert_eq!(reloaded.authority_chain_total_rotations(), 70);
    assert_eq!(reloaded.authority_chain_checkpoint().compacted_rotations, 6);

    // Explicit `compact_and_anchor_authority_chain` + finalized on-chain seal checkpoint reload
    // via `open_with_sealed_checkpoint` (`try_from_sealed_checkpoint`)!
    let preview_ck = reloaded
        .compact_and_anchor_authority_chain(Hash32::ZERO)
        .unwrap();
    let ck_ext = preview_ck.seal_extension_commitment().to_vec();
    let (seal_committee, seal_header, seal_cert) =
        test_certified_seal_header(&chain_domain, year_1000 + 100_000, ck_ext);
    let anchor_seal_id = PreSunsetAnchor::seal_header_id(&chain_domain, &seal_header);
    reloaded
        .register_verified_seal_checkpoint_commitment(
            &seal_header,
            &seal_cert,
            &chain_domain,
            &seal_committee,
        )
        .expect("verified seal checkpoint commitment must register");
    let ck = reloaded
        .compact_and_anchor_authority_chain(anchor_seal_id)
        .unwrap();
    assert_eq!(ck.compacted_rotations, 70);
    assert_eq!(ck.anchor_seal_hash, Some(anchor_seal_id));
    // `S4-07`: When compacted_rotations > 0, `authority_chain_texts()` emits the pruned
    // seal-anchored checkpoint text FIRST (with zero active trailing rotations here).
    let chain_texts = reloaded.authority_chain_texts();
    assert_eq!(chain_texts.len(), 1);
    let emitted_ck = ReleaseAuthorityCheckpoint::from_text(&chain_texts[0])
        .expect("compacted chain must emit ReleaseAuthorityCheckpoint text first");
    assert_eq!(emitted_ck.compacted_rotations, 70);
    assert_eq!(emitted_ck.anchor_seal_hash, Some(anchor_seal_id));
    assert!(emitted_ck.proof_rotations.is_empty());
    drop(reloaded);

    let anchored_reloaded = NodeSwarmUpdater::open_with_sealed_checkpoint(
        dir.clone(),
        Address([0x11; 32]),
        AutoUpdateMode::Eager,
        founder,
        &seal_header,
        &seal_cert,
        &chain_domain,
        &seal_committee,
    )
    .expect("seal-anchored Year-1000 checkpoint must verify and reload cleanly");
    assert_eq!(
        *anchored_reloaded.current_release_authority(),
        year_1000_head
    );
    assert_eq!(anchored_reloaded.authority_chain_total_rotations(), 70);
    assert_eq!(
        anchored_reloaded
            .authority_chain_checkpoint()
            .anchor_seal_hash,
        Some(anchor_seal_id)
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Stress Audits `[S3-03]` & `[S3-04]`:
/// - `CompactSealedComputeWindow` aggregates simulated **1,000,000,000 equal miners** (`>= 85%`)
///   with zero 16,384 signer cap, defeats the `0.16%` 16-slot censorship attack, persists in
///   strictly `< 2 MiB` on disk (`XCRCW02`), and survives restarts intact.
/// - Both explicit Phase 2 AND automatic `CUSTODIAN_INACTIVITY_SUNSET_EPOCHS` install an explicit
///   `NodeReleaseManifest::unsigned(...)` once backed by `>= 85%` + grace period, while still
///   rejecting frozen-Mainnet `protocol_version` mutations even with 100% compute!
#[test]
fn phase2_keyholder_free_and_compact_window_1b_miners_under_2mib_with_anti_censorship() {
    let dir = scratch("s3_04_compact_1b_phase2");
    let p0 = policy(2, &[1, 2, 3]);
    let root = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let mainnet_rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let frozen_ver = mainnet_rules.max_known_version();
    let handover_rules = ReleaseHandoverRules {
        window_epochs: 120,
        grace_epochs: 30,
    };

    let target = PlatformTarget::current().unwrap_or_else(other_target);
    let build_num = xcr_primitives::BUILD_NUMBER + 400;
    let payload = vec![0x66; 70_000]; // 3 chunks
    let art = NodeBinaryArtifact::from_binary(target, &payload, None).unwrap();
    let unsigned_manifest = NodeReleaseManifest::unsigned(
        format!("1.0.{build_num}.phase2"),
        build_num,
        frozen_ver,
        1,
        None,
        0,
        "1B-miner keyholder-free reproducible build",
        vec![art.clone()],
    )
    .unwrap();
    assert!(!unsigned_manifest.has_keyholder_signatures());
    let honest_digest = unsigned_manifest.reproducible_build_hash();

    let mut node = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x22; 32]),
        AutoUpdateMode::Eager,
        root,
    )
    .with_network(NetworkProfile::Mainnet)
    .with_handover_rules(handover_rules);

    // Simulate 1,000,000,000 equal miners (`largest_author_work = 1`, `top_six_authors_work = 6`)
    // PLUS a 0.16%-compute attacker spamming 16 bogus digests (`100_000` work = `0.01%` each).
    let mut attacker_digests: Vec<(Hash32, u128)> = (1..=16u8)
        .map(|i| (Hash32([0xD0 + i; 32]), 100_000u128))
        .collect();
    // Honest 85% reproducible build backing across 850,000,000 distinct equal miners:
    attacker_digests.push((honest_digest, 850_000_000u128));

    let base_epoch = xcr_release::CUSTODIAN_INACTIVITY_SUNSET_EPOCHS; // 5 years of custodian silence!
    for offset in 0..120u64 {
        let ep = base_epoch + offset;
        let tally = EpochReleaseWorkTally::with_concentration(
            ep,
            1_000_000_000u128,
            1,
            6,
            attacker_digests.clone(),
        );
        assert!(node.record_sealed_epoch_work_tally(tally));
    }

    // Verify 1B-miner compact window size on disk is strictly `< 2 MiB` (`XCRCW02`)!
    let bin_path = dir.join("releases").join("compact_compute_window.bin");
    let disk_bytes = fs::read(&bin_path).expect("compact_compute_window.bin must be persisted");
    assert!(
        disk_bytes.starts_with(&xcr_release::COMPACT_COMPUTE_WINDOW_MAGIC),
        "compact window must use XCRCW02 binary format"
    );
    assert!(
        disk_bytes.len() < xcr_release::MAX_COMPACT_COMPUTE_WINDOW_BYTES,
        "compact window must be strictly < 2 MiB, got {} bytes",
        disk_bytes.len()
    );

    // Anti-censorship proof: honest digest evicted the weakest attacker slot and hit 8,500 bps!
    assert_eq!(node.build_backing_bps(&honest_digest), 8_500);
    assert!(node.is_build_backed(&honest_digest));
    assert!(node.compact_compute_window().covers_full_window());
    assert!(node.compact_compute_window().requires_supermajority());

    // Restart the node and prove the compact compute window & `backed_since` survive cleanly!
    drop(node);
    let mut reloaded = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x22; 32]),
        AutoUpdateMode::Eager,
        root,
    )
    .with_network(NetworkProfile::Mainnet)
    .with_handover_rules(handover_rules);
    assert!(reloaded.compact_compute_window().covers_full_window());
    assert_eq!(reloaded.build_backing_bps(&honest_digest), 8_500);
    assert!(reloaded.is_build_backed(&honest_digest));

    // Custodian inactivity sunset (`base_epoch + 119 >= CUSTODIAN_INACTIVITY_SUNSET_EPOCHS`)
    // automatically transitions governance into keyholder-free Phase 2:
    let ingest_epoch = base_epoch + 119;
    assert_eq!(
        reloaded.ingest_manifest(&unsigned_manifest.to_manifest_text(), ingest_epoch),
        Ok(true),
        "unsigned Phase-2 manifest backed by >= 85% of 1B miners must be ingested"
    );

    // Verify chunk assembly works for the unsigned Phase-2 manifest via
    // `SwarmChunkAssembler::from_installable_node_manifest`!
    let asm = reloaded
        .new_chunk_assembler_for(&unsigned_manifest, target, ingest_epoch)
        .expect("unsigned Phase-2 manifest must construct SwarmChunkAssembler");
    assert_eq!(asm.total_chunks(), 3);

    // Before grace period elapses: refused with `GracePeriodNotElapsed`.
    assert_eq!(
        reloaded.check_release_installable(&unsigned_manifest, ingest_epoch + 10, &mainnet_rules),
        Err(ReleaseInstallRefused::GracePeriodNotElapsed)
    );

    // After grace period elapses: passes with `keyholder_free_phase2 == true` and
    // `custodian_inactivity_sunset_triggered == true`!
    let ready_epoch = ingest_epoch + handover_rules.grace_epochs;
    let verdict = reloaded
        .check_release_installable(&unsigned_manifest, ready_epoch, &mainnet_rules)
        .expect("unsigned Phase-2 manifest must be installable once grace period elapses");
    assert!(verdict.supermajority_required);
    assert!(verdict.keyholder_free_phase2);
    assert!(verdict.custodian_inactivity_sunset_triggered);

    // Stage & pass safeguards -> `ready_to_apply` succeeds for the unsigned Phase-2 build once
    // both the Phase-2 grace period and the 24h shadow notice period have elapsed!
    let staged = dir.join("staged-unsigned-phase2");
    fs::write(&staged, &payload).unwrap();
    reloaded
        .staged_verified_exes
        .insert(build_num, staged.clone());
    let apply_epoch = ready_epoch.max(ingest_epoch + super::shadow::SHADOW_SEALS);
    reloaded.pass_safeguards_for_test(build_num, apply_epoch);
    let (applied_path, applied_manifest) = reloaded
        .ready_to_apply(apply_epoch, &mainnet_rules, &[])
        .expect("unsigned Phase-2 release must be ready to apply");
    assert_eq!(applied_path, staged);
    assert_eq!(applied_manifest.build_number, build_num);

    // Even with 100% compute in keyholder-free Phase 2, Frozen Mainnet Protocol Invariant STILL
    // rejects any unsigned manifest attempting to mutate `protocol_version`!
    let bad_proto = NodeReleaseManifest::unsigned(
        format!("2.0.{}.bad", build_num + 1),
        build_num + 1,
        frozen_ver + 1,
        1,
        None,
        0,
        "illegal protocol bump",
        vec![art],
    )
    .unwrap();
    assert!(
        reloaded
            .ingest_manifest(&bad_proto.to_manifest_text(), ready_epoch)
            .is_err()
    );
    assert_eq!(
        reloaded.check_release_installable(&bad_proto, ready_epoch, &mainnet_rules),
        Err(ReleaseInstallRefused::FrozenMainnetProtocolVersionChange)
    );

    // Full 720-bucket worst-case size check (43,200-epoch production window with 16 active digests
    // in every bucket): MUST stay strictly `< 2 MiB`!
    let mut full_prod = CompactSealedComputeWindow::new(ReleaseHandoverRules::PHASE2.window_epochs);
    for bucket in 0..720u64 {
        let ep = bucket * 60 + 1;
        full_prod.observe_epoch(EpochReleaseWorkTally::with_concentration(
            ep,
            1_000_000_000u128,
            1,
            6,
            attacker_digests.clone(),
        ));
    }
    let worst_case_bytes = full_prod.to_bytes();
    assert!(
        worst_case_bytes.len() < xcr_release::MAX_COMPACT_COMPUTE_WINDOW_BYTES,
        "720-bucket saturated window must be < 2 MiB, got {} bytes",
        worst_case_bytes.len()
    );
    assert_eq!(
        CompactSealedComputeWindow::from_bytes(&worst_case_bytes),
        Some(full_prod)
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Stress Audit `[S3-03]` / `[E-04]`: `SLH-DSA-256s` (`29,857 B`) release manifests verify,
/// ingest, stage, and rotate cleanly through `NodeSwarmUpdater`.
#[test]
fn slh_dsa_256s_release_manifest_verifies_and_ingests_in_swarm_updater() {
    let dir = scratch("s3_03_slh_dsa_256s");
    let seed = [0xC3; 32];
    let authority = ReleaseAuthority::single_signer_slh_dsa_256s(&seed);
    let target = other_target();
    let payload = vec![0x91; 40_000];
    let art = NodeBinaryArtifact::from_binary(target, &payload, None).unwrap();
    let build = xcr_primitives::BUILD_NUMBER + 505;
    let rules = RuleSchedule::for_network(NetworkProfile::Mainnet);

    let (manifest, signed_auth) = NodeReleaseManifest::sign_slh_dsa_256s(
        &seed,
        format!("1.0.{build}.slh"),
        build,
        rules.max_known_version(),
        1,
        None,
        0,
        "SLH-DSA-256s signed release",
        vec![art],
    )
    .expect("SLH-DSA-256s manifest must sign");
    assert_eq!(signed_auth, authority);
    assert_eq!(
        manifest.hybrid_sig.len(),
        xcr_crypto::SLH_DSA_256S_WIRE_SIG_BYTES
    );

    let mut updater = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x33; 32]),
        AutoUpdateMode::StageOnly,
        authority,
    )
    .with_network(NetworkProfile::Mainnet);

    assert_eq!(
        updater.ingest_manifest(&manifest.to_manifest_text(), 42),
        Ok(true)
    );
    let verdict = updater
        .check_release_installable(&manifest, 42, &rules)
        .expect("SLH-DSA-256s manifest must pass check_release_installable");
    assert!(!verdict.keyholder_free_phase2);

    // Reload across restart preserves the SLH-DSA-256s manifest cleanly!
    drop(updater);
    let reloaded = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x33; 32]),
        AutoUpdateMode::StageOnly,
        authority,
    )
    .with_network(NetworkProfile::Mainnet);
    assert!(reloaded.latest_manifest_text().is_some());

    let _ = fs::remove_dir_all(&dir);
}

/// Stress Audit `[S3-08]`:
/// 1. Across `10,000` simulated node IDs, **100% (>= 99.9%)** DO NOT trigger HTTPS fallback at
///    `t = 10s`; Wave-0 canary seeders are ~`0.01%`, and Waves `1..=6` stagger exponentially with
///    randomized `120s..=900s` stall windows.
/// 2. Rarest-first chunk selection guided by `SwarmBitfieldWire` requests the rarest missing chunk
///    FIRST (never sequential `0, 1, 2`), emits `SwarmBitfield` advertisements, handles
///    `ReleaseChunkNotHeld` immediately without penalizing honest peers, and suppresses HTTPS
///    fallback even past the node's wave timer while ANY healthy peer advertises needed chunks!
/// 3. Origin circuit-breaker trips cleanly after `MAX_HTTPS_FALLBACK_ATTEMPTS` consecutive failures.
#[test]
fn swarm_chunks_rarest_first_bitfield_and_canary_wave_defeat_1b_https_thundering_herd() {
    let dir = scratch("s3_08_rarest_first_and_stagger");
    let release_digest = Hash32([0x5E; 32]);
    let build = xcr_primitives::BUILD_NUMBER + 600;

    // 1. Simulate 10,000 distinct node IDs at t = 10s (and t = 45s):
    let mut fired_at_10s = 0usize;
    let mut wave0_count = 0usize;
    let mut waves_1_to_6_in_120_900 = 0usize;
    for i in 0..10_000u32 {
        let node_id = Address(xcr_crypto::domain_hash("S3_08.NODE", &[&i.to_le_bytes()]).0);
        let sched = HttpsFallbackSchedule::for_node(&node_id, build, &release_digest);
        if sched.is_eligible(Duration::from_secs(10), Duration::from_secs(10), false) {
            fired_at_10s += 1;
        }
        if sched.wave_tier == 0 {
            wave0_count += 1;
            assert!(
                sched.stall_window
                    >= Duration::from_secs(swarm_chunks::HTTPS_CANARY_STALL_MIN_SECS)
                    && sched.stall_window
                        <= Duration::from_secs(swarm_chunks::HTTPS_CANARY_STALL_MAX_SECS)
            );
        } else {
            let s = sched.stall_window.as_secs();
            assert!(
                (swarm_chunks::HTTPS_STALL_MIN_SECS..=swarm_chunks::HTTPS_STALL_MAX_SECS)
                    .contains(&s),
                "non-canary stall window {s}s out of 120..=900s range"
            );
            waves_1_to_6_in_120_900 += 1;
        }
    }
    assert_eq!(
        fired_at_10s, 0,
        "0% (must be >= 99.9% suppressed) of nodes may hit HTTPS fallback at t = 10s"
    );
    assert!(
        wave0_count <= 10,
        "Wave-0 canary origin seeders must be ~0.01% (~1/10,000), got {wave0_count}"
    );
    assert!(waves_1_to_6_in_120_900 >= 9_990);

    // 2. Rarest-first `SwarmBitfieldWire` selection + `ReleaseChunkNotHeld` + swarm-first suppression:
    let seed = [0x6E; 32];
    let authority = ReleaseAuthority::single_signer(&seed);
    let target = other_target();
    let payload = vec![0x7B; NODE_RELEASE_CHUNK_BYTES * 8]; // 8 chunks (0..8)
    let art = NodeBinaryArtifact::from_binary(
        target,
        &payload,
        Some("https://releases.credits.example/node.bin".to_owned()),
    )
    .unwrap();
    let tree = BinaryChunkTree::build(&payload).unwrap();
    let (manifest, _) = NodeReleaseManifest::sign(
        &seed,
        format!("1.0.{build}.0"),
        build,
        1,
        1,
        None,
        0,
        "rarest-first swarm test",
        vec![art.clone()],
    )
    .unwrap();

    let mut leecher = NodeSwarmUpdater::open(
        dir.join("leecher"),
        Address([0x44; 32]),
        AutoUpdateMode::StageOnly,
        authority,
    );
    let t0 = Instant::now();
    let asm = SwarmChunkAssembler::from_node_manifest(&manifest, &authority, target).unwrap();
    leecher.active_download =
        ActiveSwarmDownload::from_assembler(&manifest, target, asm, &Address([0x44; 32]), 0, t0);
    leecher.curl_program = dir.join("no-such-curl").into_os_string();

    let p1: SocketAddr = "127.0.0.1:22001".parse().unwrap();
    let p2: SocketAddr = "127.0.0.1:22002".parse().unwrap();
    let p3: SocketAddr = "127.0.0.1:22003".parse().unwrap();

    // p1, p2, p3 all hold chunks 0..=5 (rarity 3); p2 & p3 hold chunk 6 (rarity 2);
    // ONLY p3 holds chunk 7 (rarity 1 — the rarest piece!).
    let make_bf = |chunks: &[u32]| {
        let mut bf = SwarmBitfieldWire::new(build, target.as_str().to_owned(), 8).unwrap();
        for &c in chunks {
            assert!(bf.set_chunk(c));
        }
        bf
    };
    assert!(leecher.ingest_peer_bitfield(p1, make_bf(&[0, 1, 2, 3, 4, 5])));
    assert!(leecher.ingest_peer_bitfield(p2, make_bf(&[0, 1, 2, 3, 4, 5, 6])));
    assert!(leecher.ingest_peer_bitfield(p3, make_bf(&[0, 1, 2, 3, 4, 5, 6, 7])));

    // Even WAY past the node's own staggered wave delay + stall window, HTTPS fallback MUST be
    // suppressed because healthy peers advertise missing chunks via `SwarmBitfieldWire`!
    let sched = leecher.active_https_fallback_schedule().unwrap();
    let far_future = t0 + sched.wave_delay + sched.stall_window + Duration::from_secs(60);
    let reqs = leecher.poll_swarm_requests_at(&[(p1, build), (p2, build), (p3, build)], far_future);
    assert!(
        !leecher.active_download.as_ref().unwrap().https_attempted,
        "swarm-first suppression must NEVER fire HTTPS while healthy peers advertise missing chunks"
    );

    // Verify rarest-first order: chunk 7 (rarity 1, MUST go to p3) and chunk 6 (rarity 2, p2/p3)
    // MUST be requested BEFORE common chunks 0..=5!
    let chunk_reqs: Vec<(SocketAddr, u32)> = reqs
        .iter()
        .filter_map(|(peer, msg)| match msg {
            P2pMessage::RequestReleaseChunk { chunk_index, .. } => Some((*peer, *chunk_index)),
            _ => None,
        })
        .collect();
    assert_eq!(chunk_reqs.len(), MAX_IN_FLIGHT_SWARM_CHUNKS);
    assert_eq!(
        chunk_reqs[0],
        (p3, 7),
        "rarest chunk 7 (rarity 1) must be requested FIRST from sole holder p3: {chunk_reqs:?}"
    );
    assert_eq!(
        chunk_reqs[1].1, 6,
        "second-rarest chunk 6 (rarity 2) must be requested SECOND: {chunk_reqs:?}"
    );
    assert!(chunk_reqs[1].0 == p2 || chunk_reqs[1].0 == p3);

    // Handle `ReleaseChunkNotHeld` cleanly: if p2 replies `ReleaseChunkNotHeld` for chunk 6,
    // the slot frees immediately WITHOUT penalizing p2, and next poll routes chunk 6 to p3!
    let (p_for_6, _) = chunk_reqs[1];
    assert!(leecher.ingest_chunk_not_held(p_for_6, build, target.as_str(), 6));
    assert!(
        !leecher
            .active_download
            .as_ref()
            .unwrap()
            .peer_penalties
            .contains_key(&p_for_6),
        "ReleaseChunkNotHeld must NOT penalize an honest peer with timeout backoff"
    );
    let rerouted =
        leecher.poll_swarm_requests_at(&[(p1, build), (p2, build), (p3, build)], far_future);
    let rerouted_6: Vec<SocketAddr> = rerouted
        .iter()
        .filter_map(|(peer, msg)| match msg {
            P2pMessage::RequestReleaseChunk { chunk_index: 6, .. } => Some(*peer),
            _ => None,
        })
        .collect();
    let other_holder = if p_for_6 == p2 { p3 } else { p2 };
    assert_eq!(
        rerouted_6,
        vec![other_holder],
        "chunk 6 must immediately re-route to remaining holder"
    );

    // Receive verified chunk 7 -> local_swarm_bitfield advertises chunk 7 and poll emits SwarmBitfield!
    let c7_start = 7 * NODE_RELEASE_CHUNK_BYTES;
    assert_eq!(
        leecher.ingest_p2p_chunk_from(
            Some(p3),
            build,
            target.as_str(),
            7,
            8,
            payload[c7_start..].to_vec(),
            tree.prove(7).unwrap(),
        ),
        Ok(false)
    );
    let local_bf = leecher
        .local_swarm_bitfield(build, target)
        .expect("partial downloader must advertise verified chunks via SwarmBitfieldWire");
    assert!(local_bf.has_chunk(7));
    assert_eq!(local_bf.have_count(), 1);
    let next_msgs = leecher.poll_swarm_requests_at(
        &[(p1, build), (p2, build), (p3, build)],
        far_future + Duration::from_millis(50),
    );
    assert!(
        next_msgs.iter().any(
            |(_, m)| matches!(m, P2pMessage::SwarmBitfield { bitfield } if bitfield.has_chunk(7))
        ),
        "poll_swarm_requests must advertise local SwarmBitfieldWire to peers"
    );

    // Verify `serve_chunk_or_not_held` returns `ReleaseChunkData` for chunk 7 and
    // `ReleaseChunkNotHeld` for chunk 0 (not yet held)!
    assert!(matches!(
        leecher.serve_chunk_or_not_held(p1, build, target.as_str(), 7),
        Some(P2pMessage::ReleaseChunkData { chunk_index: 7, .. })
    ));
    assert!(matches!(
        leecher.serve_chunk_or_not_held(p1, build, target.as_str(), 0),
        Some(P2pMessage::ReleaseChunkNotHeld { chunk_index: 0, .. })
    ));

    // 3. Origin circuit-breaker: repeated HTTPS failures apply jittered exponential backoff and
    //    open the circuit breaker after `MAX_HTTPS_FALLBACK_ATTEMPTS`.
    let mut breaker_now = far_future + Duration::from_secs(10);
    for attempt in 1..=swarm_chunks::MAX_HTTPS_FALLBACK_ATTEMPTS {
        // Poll with no peers so HTTPS fallback runs (fake missing curl binary fails synchronously).
        let _ = leecher.poll_swarm_requests_at(&[], breaker_now);
        // Drain worker thread result if `HttpsFetch::start` spawned one.
        let dl_ref = leecher.active_download.as_ref().unwrap();
        if dl_ref.https_fetch.is_some() {
            let deadline = Instant::now() + Duration::from_secs(5);
            while leecher
                .active_download
                .as_ref()
                .unwrap()
                .https_fetch
                .is_some()
            {
                assert!(Instant::now() < deadline);
                let _ = leecher.poll_swarm_requests_at(&[], breaker_now);
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let dl_after = leecher.active_download.as_ref().unwrap();
        assert_eq!(dl_after.https_failures, attempt);
        if attempt < swarm_chunks::MAX_HTTPS_FALLBACK_ATTEMPTS {
            assert!(!dl_after.https_circuit_open);
            let next_retry = dl_after
                .https_next_retry_at
                .expect("exponential backoff must be armed");
            assert!(next_retry > breaker_now);
            breaker_now = next_retry;
        } else {
            assert!(
                dl_after.https_circuit_open,
                "origin circuit breaker must trip after MAX_HTTPS_FALLBACK_ATTEMPTS"
            );
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Stress Audit `[HIGH-4]`: `binary_swap.rs` arms the rollback sentinel BEFORE swapping the live
/// binary, eliminates the `ENOENT` window, sweeps stale Windows `.aside.*` orphans, and recovers
/// automatically on startup from simulated crashes at EVERY point in the swap sequence!
#[test]
fn binary_swap_recovers_cleanly_from_mid_swap_crashes_and_armed_sentinel() {
    let dir = scratch("high4_binary_swap_crash_recovery");
    let old_bytes = b"KNOWN-GOOD-PREVIOUS-NODE-BINARY".to_vec();
    let new_bytes = b"NEW-CANDIDATE-NODE-BINARY-BUILD-999".to_vec();
    let new_hex = Hash32(xcr_crypto::sha256(&new_bytes)).to_hex();

    // Scenario 1: Simulated mid-swap crash leaving `cur_exe` missing (`ENOENT`) while verified
    // `<cur_exe>.prev` + `update_boot_prev.sha256` + `<cur_exe>.new` + armed `state=swapping`
    // sentinel are on disk -> startup recovery restores `old_bytes` with zero `ENOENT` stranding!
    let s1 = dir.join("s1_enoent_prev");
    fs::create_dir_all(&s1).unwrap();
    let exe1 = s1.join("xcr-console.exe");
    let prev1 = s1.join("xcr-console.exe.prev");
    let new1 = s1.join("xcr-console.exe.new");
    let aside1 = s1.join(".xcr-console.exe.aside.deadbeef");
    fs::write(&prev1, &old_bytes).unwrap();
    fs::write(&new1, &new_bytes).unwrap();
    fs::write(&aside1, b"STALE-WINDOWS-ASIDE").unwrap();
    binary_swap::store_prev_image_hash(&s1, &old_bytes).unwrap();
    fs::write(
        s1.join(BOOT_GUARD_FILE),
        format!("target_build=999\nattempts=0\nstate=swapping\nstaged_sha256={new_hex}\n"),
    )
    .unwrap();
    assert!(!exe1.exists(), "simulated ENOENT mid-swap crash");

    assert!(
        rollback_unhealthy_boot(&s1, &exe1).unwrap(),
        "rollback_unhealthy_boot must recover missing cur_exe from verified .prev"
    );
    assert_eq!(fs::read(&exe1).unwrap(), old_bytes);
    assert!(!new1.exists(), "leftover .new must be cleaned up");
    assert!(
        !aside1.exists(),
        "stale Windows .aside.* file must be swept"
    );
    assert!(!s1.join(BOOT_GUARD_FILE).exists());

    // Scenario 2: Simulated crash immediately AFTER placing new binary at `cur_exe` while sentinel
    // still says `state=swapping` (`attempts=0`) -> watchdog is ALREADY armed on disk, counts the
    // crash, and rolls back to `.prev` after 2 failed boots!
    let s2 = dir.join("s2_post_swap_swapping_state");
    fs::create_dir_all(&s2).unwrap();
    let exe2 = s2.join("xcr-console.exe");
    let prev2 = s2.join("xcr-console.exe.prev");
    fs::write(&exe2, &new_bytes).unwrap();
    fs::write(&prev2, &old_bytes).unwrap();
    binary_swap::store_prev_image_hash(&s2, &old_bytes).unwrap();
    fs::write(
        s2.join(BOOT_GUARD_FILE),
        format!("target_build=999\nattempts=0\nstate=swapping\nstaged_sha256={new_hex}\n"),
    )
    .unwrap();
    // 1st startup: transitions `state=swapping` -> `state=armed`, attempts=1
    assert!(!rollback_unhealthy_boot(&s2, &exe2).unwrap());
    let guard_after_1 = fs::read_to_string(s2.join(BOOT_GUARD_FILE)).unwrap();
    assert!(guard_after_1.contains("state=armed"), "{guard_after_1}");
    assert!(guard_after_1.contains("attempts=1"), "{guard_after_1}");
    // 2nd startup: attempts=2
    assert!(!rollback_unhealthy_boot(&s2, &exe2).unwrap());
    // 3rd startup: rolls back cleanly to `old_bytes`!
    assert!(rollback_unhealthy_boot(&s2, &exe2).unwrap());
    assert_eq!(fs::read(&exe2).unwrap(), old_bytes);

    // Scenario 3: Simulated crash BEFORE swap (`cur_exe` still holds `old_bytes`, `state=swapping`,
    // leftover `.new` exists) -> cleans `.new` and sentinel, leaves `old_bytes` untouched!
    let s3 = dir.join("s3_pre_swap_crash");
    fs::create_dir_all(&s3).unwrap();
    let exe3 = s3.join("xcr-console.exe");
    let new3 = s3.join("xcr-console.exe.new");
    fs::write(&exe3, &old_bytes).unwrap();
    fs::write(&new3, &new_bytes).unwrap();
    binary_swap::store_prev_image_hash(&s3, &old_bytes).unwrap();
    fs::write(
        s3.join(BOOT_GUARD_FILE),
        format!("target_build=999\nattempts=0\nstate=swapping\nstaged_sha256={new_hex}\n"),
    )
    .unwrap();
    assert_eq!(
        recover_interrupted_swap(&s3, &exe3).unwrap(),
        SwapRecoveryOutcome::CleanedUnstartedSwap
    );
    assert_eq!(fs::read(&exe3).unwrap(), old_bytes);
    assert!(!new3.exists());
    assert!(!s3.join(BOOT_GUARD_FILE).exists());

    // Scenario 4: Simulated `ENOENT` crash where `.prev` is absent but verified `.new` matches
    // `staged_sha256` -> completes staged swap and keeps watchdog armed!
    let s4 = dir.join("s4_enoent_complete_new");
    fs::create_dir_all(&s4).unwrap();
    let exe4 = s4.join("xcr-console.exe");
    let new4 = s4.join("xcr-console.exe.new");
    fs::write(&new4, &new_bytes).unwrap();
    fs::write(
        s4.join(BOOT_GUARD_FILE),
        format!("target_build=999\nattempts=0\nstate=swapping\nstaged_sha256={new_hex}\n"),
    )
    .unwrap();
    assert_eq!(
        recover_interrupted_swap(&s4, &exe4).unwrap(),
        SwapRecoveryOutcome::CompletedStagedAfterCrash
    );
    assert_eq!(fs::read(&exe4).unwrap(), new_bytes);
    let guard4 = fs::read_to_string(s4.join(BOOT_GUARD_FILE)).unwrap();
    assert!(guard4.contains("state=armed"), "{guard4}");

    let _ = fs::remove_dir_all(&dir);
}

/// Stress Audit `[S3-04]`: Legacy on-disk `compute_window.txt` + `compute_window_open.txt` +
/// `signals/*.log` automatically migrate into `compact_compute_window.bin` (`XCRCW02`) on startup
/// via `CompactSealedComputeWindow::from_legacy_window`.
#[test]
fn legacy_compute_window_migrates_automatically_to_compact_window_on_startup() {
    let dir = scratch("s3_04_legacy_migration");
    let p0 = policy(2, &[1, 2, 3]);
    let root = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let rules = ReleaseHandoverRules {
        window_epochs: 10,
        grace_epochs: 5,
    };

    let mut miners: Vec<Keypair> = (1..=20u8)
        .map(|s| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [s; 32]))
        .collect();
    let shares: Vec<(Address, u64)> = miners.iter().map(|m| (m.address(), 5)).collect();

    let mut node = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x51; 32]),
        AutoUpdateMode::Eager,
        root,
    )
    .with_handover_rules(rules);
    for ep in 1..=10 {
        node.on_epoch_sealed(ep, &shares, None);
    }
    let build_hash = Hash32([0x7A; 32]);
    let source = Hash32([0x7B; 32]);
    let toolchain = Hash32([0x7C; 32]);
    for miner in miners.iter_mut().take(18) {
        let sig = ReleaseBuildSignal::sign(miner, build_hash, source, toolchain)
            .unwrap()
            .to_text();
        assert_eq!(node.ingest_build_signal(&sig), Ok(true));
    }
    drop(node);

    // Delete `compact_compute_window.bin` to simulate upgrading from a pre-S3-04 legacy node
    // that only had `compute_window.txt` + `compute_window_open.txt` + `signals/*.log` on disk!
    let compact_path = dir.join("releases").join("compact_compute_window.bin");
    assert!(compact_path.exists());
    fs::remove_file(&compact_path).unwrap();
    assert!(!compact_path.exists());

    let migrated = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x51; 32]),
        AutoUpdateMode::Eager,
        root,
    )
    .with_handover_rules(rules);
    assert!(
        compact_path.exists(),
        "startup reload must migrate legacy compute window and persist compact_compute_window.bin"
    );
    assert!(migrated.compact_compute_window().covers_full_window());
    assert!(migrated.compact_compute_window().requires_supermajority());
    assert_eq!(migrated.build_backing_bps(&build_hash), 9_000);
    assert!(migrated.is_build_backed(&build_hash));

    let _ = fs::remove_dir_all(&dir);
}

/// Wave D1 (`SC-CRIT-01`): `ready_to_apply` and `ready_to_apply_authorized` MUST fail closed
/// whenever `verified_assemblers`, `preflight_evidence`, or `shadow_transcripts` is missing,
/// whenever only a single `shadow_transcript.txt` exists without `expected_checkpoints.txt`
/// (blocking tautological self-compare), and whenever a binary cached under `--auto-update off`
/// is reloaded under `--auto-update canary` without pre-flight verification.
#[test]
fn sc_crit_01_ready_to_apply_fails_closed_when_evidence_missing_or_tautological() {
    let Some(target) = PlatformTarget::current() else {
        return;
    };
    let dir = scratch("sc_crit_01_fail_closed");
    let rel_seed = [0x91; 32];
    let authority = ReleaseAuthority::single_signer(&rel_seed);
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let build = xcr_primitives::BUILD_NUMBER + 120;
    let payload = vec![0x5e; NODE_RELEASE_CHUNK_BYTES + 512];
    let art = NodeBinaryArtifact::from_binary(target, &payload, None).unwrap();
    let (manifest, _) = NodeReleaseManifest::sign(
        &rel_seed,
        format!("0.9.{build}.0"),
        build,
        rules.max_known_version(),
        1,
        Some(200),
        0,
        "fail-closed regression",
        vec![art],
    )
    .unwrap();

    // 1. Missing any single piece of 5-gate evidence fails CLOSED (never falls through).
    let mut updater = NodeSwarmUpdater::open(
        dir.join("live"),
        Address([0x11; 32]),
        AutoUpdateMode::Canary,
        authority,
    )
    .with_network(NetworkProfile::LocalDevnet);
    assert_eq!(
        updater.ingest_manifest(&manifest.to_manifest_text(), 10),
        Ok(true)
    );
    let staged = dir.join("live-staged.bin");
    fs::write(&staged, &payload).unwrap();
    updater.staged_verified_exes.insert(build, staged);
    updater.pass_safeguards_for_test(build, 80);
    assert!(updater.ready_to_apply(80, &rules, &[]).is_some());
    assert!(updater.ready_to_apply_authorized(80, &rules, &[]).is_some());

    // Drop `preflight_evidence` -> MUST fail closed!
    let saved_preflight = updater
        .safeguards
        .preflight_evidence
        .remove(&build)
        .unwrap();
    assert!(updater.ready_to_apply(80, &rules, &[]).is_none());
    assert!(updater.ready_to_apply_authorized(80, &rules, &[]).is_none());
    updater
        .safeguards
        .preflight_evidence
        .insert(build, saved_preflight);

    // Drop `shadow_transcripts` -> MUST fail closed!
    let saved_transcript = updater
        .safeguards
        .shadow_transcripts
        .remove(&build)
        .unwrap();
    assert!(updater.ready_to_apply(80, &rules, &[]).is_none());
    assert!(updater.ready_to_apply_authorized(80, &rules, &[]).is_none());
    updater
        .safeguards
        .shadow_transcripts
        .insert(build, saved_transcript);

    // Drop `verified_assemblers` -> MUST fail closed!
    let saved_asm = updater
        .verified_assemblers
        .remove(&(build, target))
        .unwrap();
    assert!(updater.ready_to_apply(80, &rules, &[]).is_none());
    assert!(updater.ready_to_apply_authorized(80, &rules, &[]).is_none());
    updater
        .verified_assemblers
        .insert((build, target), saved_asm);

    // 2. Restart with ONLY `shadow_transcript.txt` (missing `expected_checkpoints.txt`) MUST NOT
    //    tautologically parse `expected_checkpoints` from `shadow_transcript.txt`, AND a binary
    //    cached under `--auto-update off` without preflight evidence MUST NOT enter
    //    `staged_verified_exes` on reload under `--auto-update canary`!
    let off_dir = dir.join("off_to_canary");
    let build_dir = off_dir.join("releases").join(format!("build-{build}"));
    fs::create_dir_all(&build_dir).unwrap();
    fs::write(build_dir.join("manifest.txt"), manifest.to_manifest_text()).unwrap();
    fs::write(
        build_dir.join(NodeSwarmUpdater::binary_file_name(target)),
        &payload,
    )
    .unwrap();
    fs::write(build_dir.join("shadow_passed.txt"), "80").unwrap();
    // Write ONLY candidate stdout `shadow_transcript.txt` (no `expected_checkpoints.txt`!).
    let cp = xcr_wire_protocol::update_abi::ShadowCheckpointLine {
        epoch: 11,
        state_root: Hash32([0xaa; 32]),
        circulating_bits: 100,
        burned_bits: 0,
        pool_bits: 0,
        pockets_bits: 100,
        stealth_bits: 0,
        archived_bits: 0,
    };
    fs::write(
        build_dir.join("shadow_transcript.txt"),
        format!(
            "{}\n",
            xcr_wire_protocol::update_abi::format_shadow_checkpoint(&cp)
        ),
    )
    .unwrap();

    let reloaded = NodeSwarmUpdater::open(
        off_dir,
        Address([0x12; 32]),
        AutoUpdateMode::Canary,
        authority,
    )
    .with_network(NetworkProfile::LocalDevnet);
    assert!(
        !reloaded.staged_verified_exes.contains_key(&build),
        "binary cached without preflight evidence must not be admitted to staged_verified_exes"
    );
    assert!(
        !reloaded.safeguards.shadow_transcripts.contains_key(&build),
        "shadow_transcript.txt without expected_checkpoints.txt must be rejected (no tautological self-compare)"
    );
    assert!(reloaded.ready_to_apply(80, &rules, &[]).is_none());

    let _ = fs::remove_dir_all(&dir);
}

/// Wave D1 (`SC-CRIT-02`): Boot crash-loop rollback returns the canonical executable path captured
/// BEFORE `restore_previous_executable` unlinks the inode, durably records `target_build` in
/// `releases/rolled_back.txt` + `releases/build-<N>/rejected.txt`, and prevents restarted nodes
/// from re-installing the crashing build in an infinite loop.
#[test]
fn sc_crit_02_boot_crash_loop_quarantines_build_and_returns_pre_unlink_path() {
    let Some(target) = PlatformTarget::current() else {
        return;
    };
    let dir = scratch("sc_crit_02_rollback_loop");
    let exe = dir.join("xcr-node.exe");
    let previous = b"PREVIOUS-GOOD-IMAGE".to_vec();
    let crashing = vec![0xde; NODE_RELEASE_CHUNK_BYTES + 256];
    let bad_build = xcr_primitives::BUILD_NUMBER + 130;
    fs::write(&exe, &previous).unwrap();

    super::binary_swap::install_staged_executable_for_test(&exe, &crashing, &dir, bad_build)
        .unwrap();
    assert_eq!(
        super::rollback_unhealthy_boot_path(&dir, &exe).unwrap(),
        None
    );
    assert_eq!(
        super::rollback_unhealthy_boot_path(&dir, &exe).unwrap(),
        None
    );
    let restored = super::rollback_unhealthy_boot_path(&dir, &exe)
        .unwrap()
        .expect("3rd boot after 2 crashes must roll back and return pre-unlink path");
    assert_eq!(restored, exe);
    assert_eq!(fs::read(&exe).unwrap(), previous);
    assert!(!dir.join(super::BOOT_GUARD_FILE).exists());

    // Both `releases/rolled_back.txt` and `releases/build-<N>/rejected.txt` must be persisted!
    let rolled_back_txt = fs::read_to_string(dir.join("releases").join("rolled_back.txt")).unwrap();
    assert!(
        rolled_back_txt
            .lines()
            .any(|l| l.trim() == bad_build.to_string())
    );
    assert!(
        dir.join("releases")
            .join(format!("build-{bad_build}"))
            .join("rejected.txt")
            .exists()
    );

    // Restarted `NodeSwarmUpdater` refuses to download, stage, or apply `bad_build` forever!
    let rel_seed = [0x92; 32];
    let authority = ReleaseAuthority::single_signer(&rel_seed);
    let rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    let art = NodeBinaryArtifact::from_binary(target, &crashing, None).unwrap();
    let (manifest, _) = NodeReleaseManifest::sign(
        &rel_seed,
        format!("0.9.{bad_build}.0"),
        bad_build,
        rules.max_known_version(),
        1,
        Some(200),
        0,
        "crashing release",
        vec![art],
    )
    .unwrap();
    let mut updater = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x21; 32]),
        AutoUpdateMode::Canary,
        authority,
    )
    .with_network(NetworkProfile::LocalDevnet);
    assert!(updater.rolled_back_builds().contains(&bad_build));
    assert_eq!(
        updater.ingest_manifest(&manifest.to_manifest_text(), 10),
        Ok(true)
    );
    assert!(
        updater.active_download.is_none(),
        "rolled-back build must never start a new download"
    );
    updater.staged_verified_exes.insert(bad_build, exe.clone());
    updater.pass_safeguards_for_test(bad_build, 80);
    assert!(
        updater.ready_to_apply(80, &rules, &[]).is_none(),
        "rolled-back build must never be re-installed"
    );
    assert!(updater.authorize_swap(bad_build, 80, &rules).is_err());

    let _ = fs::remove_dir_all(&dir);
}

/// Wave D1 (`SC-HIGH-04`): A legacy `ReleasePolicyRotation::draft` (with `rotation_epoch: None`)
/// rotating `founder -> P1` that was accepted before `FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`
/// (`5,256,000`) MUST survive node restarts AFTER epoch `5,256,000` (while a forged post-sunset
/// founder rotation first appearing after `5,256,000` is still rejected).
#[test]
fn sc_high_04_legacy_pre_sunset_founder_rotation_survives_restart_past_year_10() {
    let dir = scratch("sc_high_04_legacy_sunset_reload");
    let founder_seed = [0x93; 32];
    let founder_root = ReleaseAuthority::single_signer(&founder_seed);
    let p1 = policy(2, &[31, 32, 33]);
    let p1_authority = ReleaseAuthority::threshold(classical(41), &p1).unwrap();
    let sunset = xcr_release::FOUNDER_RELEASE_KEY_SUNSET_EPOCHS;

    // Legacy rotation with `rotation_epoch: None` signed by the founder key before Year 10.
    let mut rot =
        ReleasePolicyRotation::draft(founder_root, classical(41), p1.clone(), "legacy P1").unwrap();
    assert!(rot.sign_as_single_signer(&founder_seed));

    let mut node = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x31; 32]),
        AutoUpdateMode::Canary,
        founder_root,
    )
    .with_network(NetworkProfile::Mainnet);
    assert_eq!(
        node.ingest_policy_rotation(&rot.to_text(), sunset - 10),
        Ok(true)
    );
    assert_eq!(*node.current_release_authority(), p1_authority);

    // Advance the chain past Year 10 (`sunset + 10_000`) and restart!
    node.on_epoch_sealed(sunset + 10_000, &[(Address([0x41; 32]), 10)], None);
    drop(node);

    // `RB2-H02`: Post-sunset, unauthenticated local `authority_chain_epochs.txt` MUST NEVER
    // downgrade `eval_epoch` below `current_epoch`, so unanchored reload fails closed!
    let unanchored_reloaded = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x31; 32]),
        AutoUpdateMode::Canary,
        founder_root,
    )
    .with_network(NetworkProfile::Mainnet);
    assert_eq!(
        *unanchored_reloaded.current_release_authority(),
        founder_root,
        "RB2-H02: unanchored post-sunset reload MUST fail closed without a BFT PreSunsetAnchor"
    );

    // With a genuine BFT-certified pre-sunset `PreSunsetAnchor` (`sunset - 10 < sunset`),
    // the legacy pre-sunset founder -> P1 rotation survives restarts past Year 10 cleanly!
    let chain_domain = NetworkProfile::Mainnet.chain_domain();
    let ext = PreSunsetAnchor::extension_commitment(&rot.signing_digest()).to_vec();
    let (comm, hdr, cert) = test_certified_seal_header(&chain_domain, sunset - 10, ext);
    let anchor = PreSunsetAnchor {
        header: hdr,
        certificate: cert,
    };
    let reloaded = NodeSwarmUpdater::open_with_pre_sunset_anchor(
        dir.clone(),
        Address([0x31; 32]),
        AutoUpdateMode::Canary,
        founder_root,
        Some((&anchor, &chain_domain, &comm)),
    )
    .with_network(NetworkProfile::Mainnet);
    assert_eq!(
        *reloaded.current_release_authority(),
        p1_authority,
        "pre-sunset founder -> P1 rotation must survive restarts past Year 10 with a valid PreSunsetAnchor"
    );

    // Contrast: a brand-new node receiving the SAME founder rotation for the first time AFTER
    // Year 10 (`sunset + 10`) MUST still reject it!
    let mut fresh = NodeSwarmUpdater::open(
        dir.join("fresh"),
        Address([0x32; 32]),
        AutoUpdateMode::Canary,
        founder_root,
    )
    .with_network(NetworkProfile::Mainnet);
    assert!(
        fresh
            .ingest_policy_rotation(&rot.to_text(), sunset + 10)
            .is_err(),
        "founder rotation first presented after Year 10 must be rejected"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Wave D1 (`SC-HIGH-05` + `SC-MED-01` + `SC-LOW-02`):
/// 1. Unsolicited corrupted `ReleaseChunkData` from a rogue peer MUST NOT cancel an honest peer's
///    `in_flight` slot.
/// 2. `first_seen_epoch.txt` persists across restart (never silently resetting to `0`).
/// 3. `format_curl_resolve_arg` brackets IPv6 literal hosts for `curl --resolve`.
#[test]
fn sc_high_05_rogue_chunk_preserves_in_flight_and_first_seen_persists_with_ipv6_resolve() {
    let Some(target) = PlatformTarget::current() else {
        return;
    };
    let dir = scratch("sc_high_05_rogue_chunk");
    let rel_seed = [0x94; 32];
    let authority = ReleaseAuthority::single_signer(&rel_seed);
    let build = xcr_primitives::BUILD_NUMBER + 140;
    let payload = vec![0x6b; NODE_RELEASE_CHUNK_BYTES * 2 + 128];
    let art = NodeBinaryArtifact::from_binary(target, &payload, None).unwrap();
    let (manifest, _) = NodeReleaseManifest::sign(
        &rel_seed,
        format!("0.9.{build}.0"),
        build,
        1,
        1,
        None,
        0,
        "rogue chunk test",
        vec![art],
    )
    .unwrap();

    let mut updater = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x41; 32]),
        AutoUpdateMode::Canary,
        authority,
    )
    .with_network(NetworkProfile::LocalDevnet);
    assert_eq!(
        updater.ingest_manifest(&manifest.to_manifest_text(), 4_242),
        Ok(true)
    );

    let honest_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 9_000);
    let rogue_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)), 9_000);
    let now = Instant::now();
    let reqs = updater.poll_swarm_requests_at(&[(honest_peer, build)], now);
    assert!(!reqs.is_empty());
    let requested_chunk = match &reqs[0].1 {
        P2pMessage::RequestReleaseChunk { chunk_index, .. } => *chunk_index,
        other => panic!("expected RequestReleaseChunk, got {other:?}"),
    };
    assert_eq!(
        updater
            .active_download
            .as_ref()
            .unwrap()
            .in_flight
            .get(&requested_chunk)
            .map(|(p, _)| *p),
        Some(honest_peer)
    );

    // Rogue peer injects unsolicited corrupted chunk data for `requested_chunk`!
    assert!(
        updater
            .ingest_p2p_chunk_from(
                Some(rogue_peer),
                build,
                target.as_str(),
                requested_chunk,
                manifest.artifacts[&target].total_chunks(),
                vec![0xff; 64],
                Vec::new(),
            )
            .is_err()
    );
    // Honest peer's `in_flight` slot MUST still be intact!
    assert_eq!(
        updater
            .active_download
            .as_ref()
            .unwrap()
            .in_flight
            .get(&requested_chunk)
            .map(|(p, _)| *p),
        Some(honest_peer),
        "unsolicited corrupted chunk from a rogue peer must not cancel honest peer's in_flight slot"
    );

    // Restart and verify `first_seen_epoch` persisted cleanly (`4_242`, not `0`).
    drop(updater);
    let reloaded = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x41; 32]),
        AutoUpdateMode::Canary,
        authority,
    )
    .with_network(NetworkProfile::LocalDevnet);
    assert_eq!(reloaded.first_seen_epoch.get(&build).copied(), Some(4_242));

    // IPv6 literal host in `curl --resolve` MUST be bracketed (`SC-LOW-02`).
    let v6 = IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap());
    assert_eq!(
        super::https_fallback::format_curl_resolve_arg("2001:db8::1", 443, v6),
        "[2001:db8::1]:443:[2001:db8::1]"
    );
    assert_eq!(
        super::https_fallback::format_curl_resolve_arg("releases.xcr.invalid", 443, v6),
        "releases.xcr.invalid:443:[2001:db8::1]"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// CRITICAL `C-C04`: Proves `on_epoch_sealed_with_tally` (with `EpochReleaseWorkTally::with_author_works`
/// and empty `top_release_digests`) AND `on_epoch_sealed_from_shares` BOTH populate:
/// 1. `CompactSealedComputeWindow` per-author decentralization tallies; AND
/// 2. Active miner eligibility in `compute_window` so `ingest_build_signal` NEVER deadlocks with
///    `NotAComputeNode` and reaches `>= 8_500` bps cleanly for Phase-1 supermajority and
///    keyholder-free Phase-2 across restarts!
#[test]
fn c_c04_on_epoch_sealed_with_tally_and_from_shares_populate_compact_window_and_miner_signals() {
    let dir_tally = scratch("c_c04_tally_handover");
    let dir_shares = scratch("c_c04_shares_handover");
    let p0 = policy(2, &[1, 2, 3]);
    let root = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let mainnet_rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let frozen_ver = mainnet_rules.max_known_version();
    let handover_rules = ReleaseHandoverRules {
        window_epochs: 10,
        grace_epochs: 5,
    };

    let target = PlatformTarget::current().unwrap_or_else(other_target);
    let build_num = xcr_primitives::BUILD_NUMBER + 710;
    let payload = vec![0x4D; NODE_RELEASE_CHUNK_BYTES + 256];
    let art = NodeBinaryArtifact::from_binary(target, &payload, None).unwrap();
    let unsigned_manifest = NodeReleaseManifest::unsigned(
        format!("1.0.{build_num}.c04"),
        build_num,
        frozen_ver,
        1,
        None,
        0,
        "C-C04 Phase-2 unblocked release",
        vec![art],
    )
    .unwrap();
    let build_hash = unsigned_manifest.reproducible_build_hash();
    let source = Hash32([0x51; 32]);
    let toolchain = Hash32([0x52; 32]);

    // 20 equal miners (5% each -> requires_supermajority == true).
    let mut miners: Vec<Keypair> = (1..=20u8)
        .map(|s| Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x70 + s; 32]))
        .collect();
    let author_works: Vec<(Address, u128)> =
        miners.iter().map(|m| (m.address(), 100u128)).collect();

    // Part 1: `on_epoch_sealed_with_tally` with `EpochReleaseWorkTally::with_author_works` and
    // EMPTY `top_release_digests: Vec::new()` (exact pattern that previously deadlocked `xcr-node`!).
    let mut node_a = NodeSwarmUpdater::open(
        dir_tally.clone(),
        Address([0xA1; 32]),
        AutoUpdateMode::Eager,
        root,
    )
    .with_network(NetworkProfile::Mainnet)
    .with_handover_rules(handover_rules);

    for ep in 1..=10u64 {
        let tally = EpochReleaseWorkTally::with_author_works(
            ep,
            2_000,
            author_works.clone(),
            0,
            Vec::new(),
        );
        assert!(node_a.on_epoch_sealed_with_tally(tally, (ep == 10).then_some(10)));
    }
    assert!(node_a.compact_compute_window().covers_full_window());
    assert!(node_a.compact_compute_window().requires_supermajority());
    assert_eq!(
        node_a
            .compact_compute_window()
            .tracked_window_authors()
            .len(),
        20
    );
    assert_eq!(node_a.compute_window().weights().len(), 20);

    // 17 of 20 miners (85%) ingest off-chain `ReleaseBuildSignal` — MUST NOT fail with
    // `NotAComputeNode`!
    for miner in miners.iter_mut().take(17) {
        let sig = ReleaseBuildSignal::sign(miner, build_hash, source, toolchain)
            .unwrap()
            .to_text();
        assert_eq!(
            node_a.ingest_build_signal(&sig),
            Ok(true),
            "active miner from on_epoch_sealed_with_tally must never be rejected with NotAComputeNode"
        );
    }
    assert_eq!(node_a.build_backing_bps(&build_hash), 8_500);
    assert_eq!(
        node_a.compact_compute_window().backing_bps(&build_hash),
        8_500
    );
    assert!(node_a.is_build_backed(&build_hash));
    assert_eq!(
        node_a.ingest_manifest(&unsigned_manifest.to_manifest_text(), 10),
        Ok(true)
    );
    // Grace period elapses at epoch 15 -> Phase-2 installable!
    let verdict = node_a
        .check_release_installable(&unsigned_manifest, 15, &mainnet_rules)
        .expect("Phase-2 unsigned manifest must be installable after on_epoch_sealed_with_tally + miner signals");
    assert!(verdict.keyholder_free_phase2);
    assert!(verdict.supermajority_required);

    // Verify full persistence across restart!
    drop(node_a);
    let reloaded_a = NodeSwarmUpdater::open(
        dir_tally.clone(),
        Address([0xA1; 32]),
        AutoUpdateMode::Eager,
        root,
    )
    .with_network(NetworkProfile::Mainnet)
    .with_handover_rules(handover_rules);
    assert_eq!(reloaded_a.build_backing_bps(&build_hash), 8_500);
    assert!(reloaded_a.is_build_backed(&build_hash));
    assert!(
        reloaded_a
            .check_release_installable(&unsigned_manifest, 15, &mainnet_rules)
            .is_ok()
    );

    // Part 2: `on_epoch_sealed_from_shares` helper feeding real per-author shares + `signal_bits`
    // + off-chain signals AND explicit `release_digest` / `extra_digest_work` in ONE call!
    let mut node_b = NodeSwarmUpdater::open(
        dir_shares.clone(),
        Address([0xB2; 32]),
        AutoUpdateMode::Eager,
        root,
    )
    .with_network(NetworkProfile::Mainnet)
    .with_handover_rules(handover_rules);

    for ep in 1..=10u64 {
        let shares: Vec<SealedShareWork> = miners
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let share = ComputeShare::mine_cpu_share(
                    EpochId(ep),
                    &Hash32([ep as u8; 32]),
                    m.address(),
                    Some(m.address()),
                    Vec::new(),
                    0,
                    1,
                    &PoncVmConfig::devnet_profile(),
                );
                let mut w = SealedShareWork::from_compute_share(&share, None);
                w.weight = 100;
                w.signal_bits = if i < 17 { 1 } else { 0 };
                w
            })
            .collect();
        assert!(node_b.on_epoch_sealed_from_shares(ep, shares, &[], (ep == 10).then_some(10)));
    }
    assert!(node_b.compact_compute_window().requires_supermajority());
    for miner in miners.iter_mut().take(17) {
        let sig = ReleaseBuildSignal::sign(miner, build_hash, source, toolchain)
            .unwrap()
            .to_text();
        assert_eq!(node_b.ingest_build_signal(&sig), Ok(true));
    }
    assert_eq!(node_b.build_backing_bps(&build_hash), 8_500);
    assert!(node_b.is_build_backed(&build_hash));
    // Next seal automatically carries active off-chain signals into epoch 11 without double counting!
    let ep11_shares: Vec<SealedShareWork> = miners
        .iter()
        .map(|m| SealedShareWork::new(m.address(), 100, 1, None))
        .collect();
    assert!(node_b.on_epoch_sealed_from_shares(11, ep11_shares, &[], None));
    assert_eq!(node_b.build_backing_bps(&build_hash), 8_500);
    assert_eq!(
        node_b.compact_compute_window().backing_bps(&build_hash),
        8_500
    );

    let _ = fs::remove_dir_all(&dir_tally);
    let _ = fs::remove_dir_all(&dir_shares);
}

/// `P-C05` regression test: An unanchored Year-20 founder backdate (`draft_at_epoch(..., 1)`
/// presented or persisted at `2 * FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`) MUST fail closed on BOTH
/// live ingestion and disk reload, while a post-sunset or wrong-digest anchor is also rejected,
/// and ONLY a genuine BFT-certified pre-sunset `PreSunsetAnchor` is accepted.
#[test]
fn p_c05_unanchored_year20_founder_backdate_fails_closed() {
    let dir = scratch("p_c05_year20_backdate");
    let founder_seed = [0xD1; 32];
    let founder = ReleaseAuthority::single_signer(&founder_seed);
    let evil_policy = policy(2, &[21, 22, 23]);
    let evil_head = ReleaseAuthority::threshold(classical(77), &evil_policy).unwrap();
    let chain_domain = NetworkProfile::Mainnet.chain_domain();
    let year_20 = xcr_release::FOUNDER_RELEASE_KEY_SUNSET_EPOCHS * 2;

    // Compromised founder key backdates a rotation claiming `rotation_epoch = Some(1)`.
    let mut backdated = ReleasePolicyRotation::draft_at_epoch(
        founder,
        classical(77),
        evil_policy,
        "forged Year-20 backdate",
        1,
    )
    .unwrap();
    assert!(backdated.sign_as_single_signer(&founder_seed));
    let backdated_text = backdated.to_text();

    // 1. Live ingestion at Year 20 WITHOUT anchor fails closed!
    let mut live_node = NodeSwarmUpdater::open(
        dir.join("live"),
        Address([0x51; 32]),
        AutoUpdateMode::Canary,
        founder,
    );
    assert!(
        live_node
            .ingest_policy_rotation(&backdated_text, year_20)
            .is_err(),
        "unanchored Year-20 backdated founder rotation must be rejected on live ingest"
    );
    assert_eq!(*live_node.current_release_authority(), founder);

    // 2. Persisting the backdated rotation on disk (even with a forged `authority_chain_epochs.txt`
    //    claiming epoch 1!) and restarting at Year 20 fails closed!
    let restart_dir = dir.join("restart");
    let mut seed_node = NodeSwarmUpdater::open(
        restart_dir.clone(),
        Address([0x52; 32]),
        AutoUpdateMode::Canary,
        founder,
    );
    seed_node.record_sealed_epoch_work_tally(EpochReleaseWorkTally::new(year_20, 1_000, vec![]));
    drop(seed_node);
    let releases = restart_dir.join("releases");
    fs::write(releases.join("authority_chain.txt"), &backdated_text).unwrap();
    fs::write(
        releases.join("authority_chain_epochs.txt"),
        format!("{} 1\n", backdated.signing_digest().to_hex()),
    )
    .unwrap();

    let reloaded = NodeSwarmUpdater::open(
        restart_dir.clone(),
        Address([0x52; 32]),
        AutoUpdateMode::Canary,
        founder,
    );
    assert_eq!(
        *reloaded.current_release_authority(),
        founder,
        "unanchored Year-20 founder backdate on disk must fail closed on restart"
    );
    assert_ne!(*reloaded.current_release_authority(), evil_head);

    // 3. Post-sunset anchor (at Year 20) OR wrong-digest pre-sunset anchor ALSO fail closed!
    let post_ext = PreSunsetAnchor::extension_commitment(&backdated.signing_digest()).to_vec();
    let (post_comm, post_hdr, post_cert) =
        test_certified_seal_header(&chain_domain, year_20, post_ext);
    let post_anchor = PreSunsetAnchor {
        header: post_hdr,
        certificate: post_cert,
    };
    let with_post_anchor = NodeSwarmUpdater::open_with_pre_sunset_anchor(
        restart_dir.clone(),
        Address([0x52; 32]),
        AutoUpdateMode::Canary,
        founder,
        Some((&post_anchor, &chain_domain, &post_comm)),
    );
    assert_eq!(
        *with_post_anchor.current_release_authority(),
        founder,
        "post-sunset seal anchor must NOT validate a founder rotation"
    );

    let wrong_ext = PreSunsetAnchor::extension_commitment(&Hash32([0x99; 32])).to_vec();
    let (wrong_comm, wrong_hdr, wrong_cert) =
        test_certified_seal_header(&chain_domain, 100, wrong_ext);
    let wrong_anchor = PreSunsetAnchor {
        header: wrong_hdr,
        certificate: wrong_cert,
    };
    let with_wrong_anchor = NodeSwarmUpdater::open_with_pre_sunset_anchor(
        restart_dir.clone(),
        Address([0x52; 32]),
        AutoUpdateMode::Canary,
        founder,
        Some((&wrong_anchor, &chain_domain, &wrong_comm)),
    );
    assert_eq!(
        *with_wrong_anchor.current_release_authority(),
        founder,
        "pre-sunset seal anchor committing to a different digest must fail closed"
    );

    // 4. Genuine BFT-certified pre-sunset anchor (`epoch 100 < FOUNDER_RELEASE_KEY_SUNSET_EPOCHS`)
    //    committing to `backdated.signing_digest()` verifies and reloads `evil_head` cleanly!
    let valid_ext = PreSunsetAnchor::extension_commitment(&backdated.signing_digest()).to_vec();
    let (valid_comm, valid_hdr, valid_cert) =
        test_certified_seal_header(&chain_domain, 100, valid_ext);
    let valid_anchor = PreSunsetAnchor {
        header: valid_hdr,
        certificate: valid_cert,
    };
    let with_valid_anchor = NodeSwarmUpdater::open_with_pre_sunset_anchor(
        restart_dir,
        Address([0x52; 32]),
        AutoUpdateMode::Canary,
        founder,
        Some((&valid_anchor, &chain_domain, &valid_comm)),
    );
    assert_eq!(*with_valid_anchor.current_release_authority(), evil_head);

    let _ = fs::remove_dir_all(&dir);
}

/// HIGH `A3-HIGH-04` regression test: verifies `NoticePeriodAndRolloutGate` uses true seconds
/// (`EPOCH_SECS = 60`) via `for_manifest_at_epoch` so the notice period is NEVER shrunk by 60x
/// and staggered rollout spreads across the full `rollout_window_epochs * 60` second window!
#[test]
fn a3_high_04_notice_period_and_rollout_staggering_use_true_seconds_never_60x_shrunk() {
    let dir = scratch("a3_high_04_seconds");
    let seed = [0x82; 32];
    let authority = ReleaseAuthority::single_signer(&seed);
    let target = PlatformTarget::current().unwrap_or_else(other_target);
    let build = xcr_primitives::BUILD_NUMBER + 720;
    let payload = vec![0x33; 40_000];
    let art = NodeBinaryArtifact::from_binary(target, &payload, None).unwrap();
    let rollout_window_epochs = 60u64; // 1 full hour = 3,600 seconds
    let (manifest, _) = NodeReleaseManifest::sign(
        &seed,
        format!("1.0.{build}.secs"),
        build,
        1,
        1,
        None,
        rollout_window_epochs,
        "A3-HIGH-04 unit alignment test",
        vec![art],
    )
    .unwrap();

    let mut updater = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x10; 32]),
        AutoUpdateMode::Canary,
        authority,
    );
    assert_eq!(
        updater.ingest_manifest(&manifest.to_manifest_text(), 100),
        Ok(true)
    );

    // Before shadow pass: notice is 1,440 epochs * 60s = 86,400s (NEVER 1,440s!), and rollout
    // window is 60 epochs * 60s = 3,600s (NEVER 60s!).
    let gate_pre = updater.rollout_gate_for(&manifest, 100);
    assert_eq!(
        gate_pre.required_notice_secs(),
        super::shadow::SHADOW_SEALS * EPOCH_SECS
    );
    assert_eq!(
        gate_pre.rollout_window_secs(),
        rollout_window_epochs * EPOCH_SECS
    );
    assert!(gate_pre.check_manifest_invariants(&manifest, 100).is_ok());
    assert!(matches!(
        updater.evaluate_notice_and_rollout(&manifest, 100),
        Err(RolloutGateRefused::NoticePeriodNotElapsed { .. })
    ));

    // After shadow pass at epoch 1,600: check staggering across 500 distinct node addresses!
    updater.pass_safeguards_for_test(build, 1_600);
    let gate_post = updater.rollout_gate_for(&manifest, 1_600);
    assert_eq!(
        gate_post.required_notice_secs(),
        super::shadow::SHADOW_SEALS * EPOCH_SECS
    );
    assert_eq!(gate_post.rollout_window_secs(), 3_600);
    let build_hash = manifest.reproducible_build_hash();
    let canary_end_secs = 3_600 / 16; // 225s
    let early_end_secs = 3_600 / 4; // 900s
    let mut saw_early = false;
    let mut max_canary_delay_secs = 0u64;
    let mut min_early_delay_secs = u64::MAX;
    let mut max_early_delay_secs = 0u64;
    let mut min_main_delay_secs = u64::MAX;
    let mut max_main_delay_secs = 0u64;
    for i in 0..500u32 {
        let addr = Address(xcr_crypto::domain_hash("A3_H04.ADDR", &[&i.to_le_bytes()]).0);
        let sched = gate_post.schedule_for_node(&addr, &build_hash).unwrap();
        let delay = sched.unlock_unix - sched.notice_ready_unix;
        match sched.wave {
            CanaryWave::CanaryOnePercent => {
                assert!(
                    delay < canary_end_secs,
                    "canary wave must smooth-jitter inside [0, 225s), got {delay}s"
                );
                max_canary_delay_secs = max_canary_delay_secs.max(delay);
            }
            CanaryWave::EarlyNinePercent => {
                assert!(
                    (canary_end_secs..early_end_secs).contains(&delay),
                    "early wave must smooth-jitter inside [225s, 900s), got {delay}s"
                );
                min_early_delay_secs = min_early_delay_secs.min(delay);
                max_early_delay_secs = max_early_delay_secs.max(delay);
                saw_early = true;
            }
            CanaryWave::MainRollingWave => {
                assert!((early_end_secs..3_600).contains(&delay));
                min_main_delay_secs = min_main_delay_secs.min(delay);
                max_main_delay_secs = max_main_delay_secs.max(delay);
            }
        }
    }
    assert!(saw_early);
    assert!(max_canary_delay_secs < min_early_delay_secs);
    assert!(max_early_delay_secs < min_main_delay_secs);
    assert!(
        max_main_delay_secs > 3_000,
        "main wave must spread across the true 3,600s window, not collapse into 60s (max={max_main_delay_secs}s)"
    );

    // Check `evaluate_notice_and_rollout` at exact unlock_epoch - 1 vs unlock_epoch.
    let my_sched = gate_post
        .schedule_for_node(&Address([0x10; 32]), &build_hash)
        .unwrap();
    let unlock_epoch = my_sched.unlock_unix.div_ceil(EPOCH_SECS);
    if unlock_epoch > 1_600 {
        assert!(matches!(
            updater.evaluate_notice_and_rollout(&manifest, unlock_epoch - 1),
            Err(RolloutGateRefused::RolloutWaveNotOpen { .. })
        ));
    }
    assert!(
        updater
            .evaluate_notice_and_rollout(&manifest, unlock_epoch)
            .is_ok()
    );

    let _ = fs::remove_dir_all(&dir);
}

/// HIGH `binary_swap` regression test: verifies executable replacement and crash-loop rollback
/// route cleanly through `xcr_durable_fs::rename_durably` (including overwriting a read-only
/// destination image on Windows/Unix) and return the pre-unlink canonical executable path.
#[test]
fn binary_swap_uses_rename_durably_for_readonly_dest_and_rollback() {
    let dir = scratch("rename_durably_swap_rollback");
    let live_exe = dir.join("xcr-node.exe");
    let old_img = b"ORIGINAL-SIGNED-BINARY-V1".to_vec();
    let new_img = b"UPDATED-SIGNED-BINARY-V2".to_vec();
    let target_build = xcr_primitives::BUILD_NUMBER + 730;
    fs::write(&live_exe, &old_img).unwrap();

    // Mark destination read-only to prove `xcr_durable_fs::rename_durably` handles read-only
    // targets atomically without deleting before replacement.
    let mut ro = fs::metadata(&live_exe).unwrap().permissions();
    ro.set_readonly(true);
    fs::set_permissions(&live_exe, ro).unwrap();

    let installed = super::binary_swap::install_staged_executable_for_test(
        &live_exe,
        &new_img,
        &dir,
        target_build,
    )
    .expect("rename_durably must replace read-only live executable atomically");
    assert_eq!(installed, live_exe);
    assert_eq!(fs::read(&live_exe).unwrap(), new_img);
    assert_eq!(fs::read(dir.join("xcr-node.exe.prev")).unwrap(), old_img);

    // Simulate 2 failed startups -> 3rd startup restores `old_img` via `rename_durably` and
    // returns the pre-unlink canonical path!
    assert_eq!(rollback_unhealthy_boot_path(&dir, &live_exe).unwrap(), None);
    assert_eq!(rollback_unhealthy_boot_path(&dir, &live_exe).unwrap(), None);
    let restored = rollback_unhealthy_boot_path(&dir, &live_exe)
        .unwrap()
        .expect("3rd boot must roll back via rename_durably");
    assert_eq!(restored, live_exe);
    assert_eq!(fs::read(&live_exe).unwrap(), old_img);

    let _ = fs::remove_dir_all(&dir);
}

/// HIGH `shadow` & cached `chunk_tie_key` regression test: verifies shadow execution matches
/// frozen Mainnet Genesis rules (`recursive_zk_fold_enabled = true`, `supply_line = true`,
/// `legacy_supply_floor_bps == 0`) and `ActiveSwarmDownload` caches `chunk_tie_keys` matching
/// `compute_chunk_tie_key` without recomputing hashes per poll.
#[test]
fn shadow_frozen_mainnet_rules_and_cached_chunk_tie_keys_verified() {
    for net in [
        NetworkProfile::Mainnet,
        NetworkProfile::TestnetBeta,
        NetworkProfile::LocalDevnet,
    ] {
        super::shadow::verify_shadow_network_rules(net)
            .unwrap_or_else(|e| panic!("verify_shadow_network_rules({net:?}) failed: {e}"));
    }
    let mainnet_schedule = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let mainnet_genesis = mainnet_schedule.rules_at(EpochId(0));
    assert!(mainnet_genesis.recursive_zk_fold_enabled);
    assert!(mainnet_genesis.supply_line);
    assert!(mainnet_genesis.shielded_pool_deposits);
    assert!(mainnet_genesis.fast_pool_spends);
    assert!(mainnet_genesis.edge_relay_rewards);
    assert!(mainnet_genesis.elastic_fee_rooms);
    assert!(mainnet_genesis.certified_bft_dag_ordering);

    let dir = scratch("shadow_and_tie_cache");
    let follower = xcr_wal_store::WalFollower::new(dir.join("empty.wal"));
    assert_eq!(
        follower.state().legacy_supply_floor_bps,
        0,
        "shadow WalFollower must run supply-line-only (legacy_supply_floor_bps == 0)"
    );

    // Verify `ActiveSwarmDownload::chunk_tie_keys` is precomputed once for every chunk.
    let seed = [0x88; 32];
    let authority = ReleaseAuthority::single_signer(&seed);
    let target = other_target();
    let payload = vec![0x5A; NODE_RELEASE_CHUNK_BYTES * 5 + 77]; // 6 chunks
    let art = NodeBinaryArtifact::from_binary(target, &payload, None).unwrap();
    let build = xcr_primitives::BUILD_NUMBER + 740;
    let (manifest, _) = NodeReleaseManifest::sign(
        &seed,
        format!("1.0.{build}.cache"),
        build,
        1,
        1,
        None,
        0,
        "tie key cache test",
        vec![art],
    )
    .unwrap();
    let dl = ActiveSwarmDownload::from_manifest(&manifest, &authority, target, Instant::now())
        .expect("active download");
    assert_eq!(dl.chunk_tie_keys.len(), 6);
    for idx in 0..6u32 {
        assert_eq!(
            dl.chunk_tie_key(idx),
            super::swarm_chunks::compute_chunk_tie_key(&dl.selection_seed, idx)
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

/// `RB2-H02` regression test: Replicates the exact Year-20 bypass where a compromised founder
/// signs a legacy `ReleasePolicyRotation::draft` (`rotation_epoch: None`) and pairs it with a
/// forged local `authority_chain_epochs.txt = <digest> 0`. Post-sunset reload MUST ignore
/// `authority_chain_epochs.txt` and fail closed unless a BFT-certified `PreSunsetAnchor` proves
/// pre-sunset finality.
#[test]
fn rb2_h02_year20_none_rotation_epoch_with_forged_local_epochs_file_fails_closed() {
    let dir = scratch("rb2_h02_year20_none_bypass");
    let founder_seed = [0xe4; 32];
    let founder = ReleaseAuthority::single_signer(&founder_seed);
    let evil_policy = policy(2, &[51, 52, 53]);
    let evil_head = ReleaseAuthority::threshold(classical(88), &evil_policy).unwrap();
    let chain_domain = NetworkProfile::Mainnet.chain_domain();
    let year_20 = xcr_release::FOUNDER_RELEASE_KEY_SUNSET_EPOCHS * 2;

    // Compromised founder key signs a legacy rotation with `rotation_epoch: None`!
    let mut forged = ReleasePolicyRotation::draft(
        founder,
        classical(88),
        evil_policy,
        "Year-20 rotation_epoch=None bypass",
    )
    .unwrap();
    assert_eq!(forged.rotation_epoch, None);
    assert!(forged.sign_as_single_signer(&founder_seed));
    let forged_text = forged.to_text();

    // Advance node to Year 20, then plant `authority_chain.txt` + forged
    // `authority_chain_epochs.txt` claiming epoch 0!
    let mut seed_node = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x61; 32]),
        AutoUpdateMode::Canary,
        founder,
    );
    seed_node.record_sealed_epoch_work_tally(EpochReleaseWorkTally::new(year_20, 1_000, vec![]));
    drop(seed_node);

    let releases = dir.join("releases");
    fs::write(releases.join("authority_chain.txt"), &forged_text).unwrap();
    fs::write(
        releases.join("authority_chain_epochs.txt"),
        format!("{} 0\n", forged.signing_digest().to_hex()),
    )
    .unwrap();

    // Unanchored reload at Year 20 MUST fail closed (NOT downgrade eval_epoch to 0)!
    let reloaded = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x61; 32]),
        AutoUpdateMode::Canary,
        founder,
    );
    assert_eq!(
        *reloaded.current_release_authority(),
        founder,
        "RB2-H02: Year-20 rotation_epoch=None + authority_chain_epochs.txt=0 MUST fail closed"
    );
    assert_ne!(*reloaded.current_release_authority(), evil_head);

    // Only a genuine BFT-certified pre-sunset `PreSunsetAnchor` can authenticate it post-sunset.
    let ext = PreSunsetAnchor::extension_commitment(&forged.signing_digest()).to_vec();
    let (comm, hdr, cert) = test_certified_seal_header(&chain_domain, 100, ext);
    let anchor = PreSunsetAnchor {
        header: hdr,
        certificate: cert,
    };
    let anchored = NodeSwarmUpdater::open_with_pre_sunset_anchor(
        dir.clone(),
        Address([0x61; 32]),
        AutoUpdateMode::Canary,
        founder,
        Some((&anchor, &chain_domain, &comm)),
    );
    assert_eq!(*anchored.current_release_authority(), evil_head);

    let _ = fs::remove_dir_all(&dir);
}

/// `RB2-M04` regression test:
/// 1. Windows `curl` path resolves strictly under `%SystemRoot%\System32\curl.exe` (never bare `"curl"`).
/// 2. IPv6 deprecated site-local `fec0::/10` (RFC 3879) is blocked in `ipv6_is_non_public` / HTTPS fallback.
/// 3. `binary_swap` replaces a running/open executable via `xcr_durable_fs::rename_running_executable_durably`.
#[test]
fn rb2_m04_windows_curl_path_ipv6_fec0_block_and_running_exe_swap() {
    use std::ffi::OsStr;
    use std::net::Ipv6Addr;

    // 1. Absolute `default_curl_program()` + `windows_curl_path_from_system_root` hardening:
    let default_curl = super::https_fallback::default_curl_program();
    assert!(
        Path::new(&default_curl).is_absolute(),
        "default_curl_program must be absolute, got {:?}",
        default_curl
    );
    assert_eq!(
        super::https_fallback::windows_curl_path_from_system_root(Some(OsStr::new(r"D:\WinOS"))),
        PathBuf::from(r"D:\WinOS\System32\curl.exe")
    );
    assert_eq!(
        super::https_fallback::windows_curl_path_from_system_root(None),
        PathBuf::from(r"C:\Windows\System32\curl.exe")
    );
    assert_eq!(
        super::https_fallback::windows_curl_path_from_system_root(Some(OsStr::new(r".\hijack"))),
        PathBuf::from(r"C:\Windows\System32\curl.exe")
    );
    assert_eq!(
        super::https_fallback::windows_curl_path_from_system_root(Some(OsStr::new(
            r"C:\Windows\..\Temp"
        ))),
        PathBuf::from(r"C:\Windows\System32\curl.exe")
    );
    // RB4-LOW-02: UNC, verbatim-UNC, forward-slash UNC, device-namespace, drive-relative, and
    // verbatim-traversal paths MUST be rejected and fall back strictly to `C:\Windows\System32\curl.exe`.
    for bad_root in [
        r"\\attacker\share",
        r"\\?\UNC\attacker\share",
        "//attacker/share",
        r"\\.\C:\Windows",
        r"\\.\pipe\evil",
        r"C:Windows",
        r"\Windows",
        r"\\?\C:\Windows\..\Temp",
    ] {
        assert_eq!(
            super::https_fallback::windows_curl_path_from_system_root(Some(OsStr::new(bad_root))),
            PathBuf::from(r"C:\Windows\System32\curl.exe"),
            "RB4-LOW-02: untrusted SystemRoot `{bad_root}` MUST fall back to C:\\Windows\\System32\\curl.exe"
        );
    }
    assert_eq!(
        super::https_fallback::windows_curl_path_from_system_root(Some(OsStr::new(
            r"\\?\D:\WinOS"
        ))),
        PathBuf::from(r"\\?\D:\WinOS\System32\curl.exe")
    );

    // 2. IPv6 `fec0::/10` (RFC 3879 site-local) MUST be rejected as non-public!
    for addr in ["fec0::1", "fed0::1234", "feff::ffff"] {
        let ip6: Ipv6Addr = addr.parse().unwrap();
        assert!(
            super::https_fallback::ipv6_is_non_public(&ip6),
            "RB2-M04: {addr} inside fec0::/10 MUST be classified non-public"
        );
        assert!(
            !super::https_fallback::https_url_is_acceptable(&format!("https://[{addr}]/bin")),
            "RB2-M04: HTTPS URL targeting {addr} MUST be rejected"
        );
    }
    assert!(!super::https_fallback::ipv6_is_non_public(
        &"2606:4700:4700::1111".parse().unwrap()
    ));

    // 3. `install_staged_executable_for_test` uses `rename_running_executable_durably` cleanly
    //    even while the destination executable is held open with Windows `FILE_SHARE_READ | FILE_SHARE_DELETE`.
    let dir = scratch("rb2_m04_running_exe_swap");
    let exe = dir.join("xcr-node.exe");
    let v1 = b"running-image-v1";
    let v2 = b"updated-image-v2";
    fs::write(&exe, v1).unwrap();

    #[cfg(windows)]
    let _held = {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        const FILE_SHARE_DELETE: u32 = 0x0000_0004;
        fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
            .open(&exe)
            .unwrap()
    };
    super::binary_swap::install_staged_executable_for_test(
        &exe,
        v2,
        &dir,
        xcr_primitives::BUILD_NUMBER + 901,
    )
    .expect("RB2-M04: install_staged_executable must replace open running executable via rename_running_executable_durably");
    assert_eq!(fs::read(&exe).unwrap(), v2);
    #[cfg(windows)]
    drop(_held);
    let _ = fs::remove_dir_all(&dir);
}

/// `RB2-L04` regression test: A single miner MUST NOT count its weight toward two distinct
/// release digests in the same epoch — neither via combining explicit `top_release_digests` with
/// an off-chain `ReleaseBuildSignal` nor by submitting shares signaling two distinct digests.
#[test]
fn rb2_l04_single_miner_cannot_count_weight_toward_two_digests_same_epoch() {
    let dir = scratch("rb2_l04_no_double_count");
    let founder_seed = [0xf1; 32];
    let founder = ReleaseAuthority::single_signer(&founder_seed);
    let miner_seed = [0xf2; 32];
    let mut miner_kp = xcr_crypto::Keypair::from_seed(
        xcr_crypto::SignatureScheme::HybridSchnorr25519MlDsa65,
        miner_seed,
    );
    let miner_addr = miner_kp.address();

    let digest_a = Hash32([0xaa; 32]);
    let digest_b = Hash32([0xbb; 32]);

    // 1. `record_sealed_epoch_work_tally`: Miner votes `digest_a` explicitly in epoch 2 while
    //    holding an active off-chain `ReleaseBuildSignal` for `digest_b`: `digest_b` MUST NOT
    //    receive double-counted weight on top of `digest_a`!
    let mut node = NodeSwarmUpdater::open(
        dir.join("tally"),
        Address([0x71; 32]),
        AutoUpdateMode::Canary,
        founder,
    );
    // Epoch 1 establishes miner eligibility and explicitly backs `digest_a` (100/100).
    assert!(
        node.record_sealed_epoch_work_tally(EpochReleaseWorkTally::with_author_works(
            1,
            100,
            vec![(miner_addr, 100)],
            0,
            vec![(digest_a, 100)],
        ))
    );
    let signal_b = ReleaseBuildSignal::sign(
        &mut miner_kp,
        digest_b,
        Hash32([0x11; 32]),
        Hash32([0x22; 32]),
    )
    .unwrap();
    assert_eq!(node.ingest_build_signal(&signal_b.to_text()), Ok(true));

    // Epoch 2: miner's 100 work explicitly backs `digest_a` in `top_release_digests` while its
    // off-chain `ReleaseBuildSignal` points to `digest_b`.
    assert!(
        node.record_sealed_epoch_work_tally(EpochReleaseWorkTally::with_author_works(
            2,
            100,
            vec![(miner_addr, 100)],
            0,
            vec![(digest_a, 100)],
        ))
    );
    assert_eq!(
        node.compact_compute_window.backing_bps(&digest_a),
        10_000,
        "explicit digest_a keeps its 200/200 (10000 bps) work across epochs 1..=2"
    );
    assert_eq!(
        node.compact_compute_window.backing_bps(&digest_b),
        0,
        "RB2-L04: single miner MUST NOT double-count epoch-2 work toward second digest_b"
    );

    // 2. `on_epoch_sealed_from_shares`: Miner submitting two shares in epoch 3 with conflicting
    //    explicit digests `digest_a` and `digest_b` gets ZERO digest weight for epoch 3!
    let mut share_node = NodeSwarmUpdater::open(
        dir.join("shares"),
        Address([0x72; 32]),
        AutoUpdateMode::Canary,
        founder,
    );
    assert!(share_node.on_epoch_sealed_from_shares(
        3,
        [
            SealedShareWork::new(miner_addr, 50, 0, Some(digest_a)),
            SealedShareWork::new(miner_addr, 50, 0, Some(digest_b)),
        ],
        &[],
        None,
    ));
    assert_eq!(share_node.compact_compute_window.backing_bps(&digest_a), 0);
    assert_eq!(share_node.compact_compute_window.backing_bps(&digest_b), 0);

    // 3. `on_epoch_sealed_from_shares`: Miner with explicit `digest_a` on share 1 and `None` on
    //    share 2 while off-chain signal targets `digest_b` MUST NOT count share 2 toward `digest_b`!
    assert_eq!(
        share_node.ingest_build_signal(&signal_b.to_text()),
        Ok(true)
    );
    assert!(share_node.on_epoch_sealed_from_shares(
        4,
        [
            SealedShareWork::new(miner_addr, 60, 0, Some(digest_a)),
            SealedShareWork::new(miner_addr, 40, 0, None),
        ],
        &[],
        None,
    ));
    assert_eq!(
        share_node.compact_compute_window.backing_bps(&digest_a),
        3_000
    );
    assert_eq!(
        share_node.compact_compute_window.backing_bps(&digest_b),
        0,
        "RB2-L04: miner with explicit digest_a share MUST NOT credit unspecified share to conflicting off-chain digest_b"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Regression test (`S2-4.1`): `SealedShareWork::from_compute_share(&share, None)` and
/// `SealedShareWork::from_share(&share)` automatically extract `ComputeShare::release_digest`,
/// feeding Phase-2 work across `20,000` distinct miners (`> 16,384` legacy cap) directly into
/// `CompactSealedComputeWindow`, surviving disk restart with zero 256-author collapse and
/// authorizing an unsigned Phase-2 `NodeReleaseManifest`.
#[test]
fn s2_4_1_compute_share_release_digest_ingests_20k_miners_and_survives_restart() {
    let dir = scratch("s2_4_1_compute_share_release_digest");
    let founder = ReleaseAuthority::single_signer(&[0xC1; 32]);
    let mainnet_rules = RuleSchedule::for_network(NetworkProfile::Mainnet);
    let build = xcr_primitives::BUILD_NUMBER + 910;
    let payload = vec![0x6Au8; NODE_RELEASE_CHUNK_BYTES * 2];
    let art = NodeBinaryArtifact::from_binary(other_target(), &payload, None).unwrap();
    let unsigned_manifest = NodeReleaseManifest::unsigned(
        format!("2.0.{build}.0"),
        build,
        mainnet_rules.max_known_version(),
        1,
        None,
        0,
        "S2-4.1 ComputeShare release_digest Phase-2 build",
        vec![art],
    )
    .unwrap();
    let target_digest = unsigned_manifest.reproducible_build_hash();

    let test_rules = ReleaseHandoverRules {
        window_epochs: 4,
        grace_epochs: 2,
    };
    let mut node = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x81; 32]),
        AutoUpdateMode::Canary,
        founder,
    )
    .with_network(NetworkProfile::Mainnet)
    .with_handover_rules(test_rules);
    node.adopt_ledger_handover(Some(10));

    // Feed 4 sealed epochs of 5,000 distinct miners each = 20,000 distinct miners (> 16,384 cap!)
    // carrying `ComputeShare::release_digest = Some(target_digest)` directly on the share struct.
    // First 2 epochs use `from_compute_share(&share, None)` (existing caller shape), next 2 use
    // `from_share(&share)`!
    for ep in 11..=14u64 {
        let mut works = Vec::with_capacity(5_000);
        for m in 0..5_000u32 {
            let global_idx = ((ep - 11) as u32) * 5_000 + m;
            let author =
                Address(xcr_crypto::domain_hash("S2_4_1.MINER", &[&global_idx.to_le_bytes()]).0);
            // 90% of miners embed `Some(target_digest)`; 10% leave `None`.
            let embedded = (m % 10 != 0).then_some(target_digest);
            let share = xcr_ponc::ComputeShare {
                id: Hash32([0u8; 32]),
                epoch: EpochId(ep),
                author,
                parents: Vec::new(),
                work: xcr_ponc::WorkProof::CpuVm {
                    nonce: u64::from(global_idx),
                    digest: Hash32([1u8; 32]),
                },
                verified_weight: 10,
                signal_bits: 0,
                reward: None,
                vrf_anchor: [0u8; 32],
                shard_id: 0,
                extra_nonce: 0,
                release_digest: embedded,
            };
            let w = if ep <= 12 {
                SealedShareWork::from_compute_share(&share, None)
            } else {
                SealedShareWork::from_share(&share)
            };
            assert_eq!(w.release_digest, embedded);
            works.push(w);
        }
        assert!(node.on_epoch_sealed_from_shares(ep, works, &[], Some(10)));
    }
    assert_eq!(node.build_backing_bps(&target_digest), 9_000);
    assert!(node.is_build_backed(&target_digest));
    drop(node);

    // Reload from disk and verify ZERO collapse on restart + Phase-2 unsigned manifest accepted!
    let mut reloaded = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x81; 32]),
        AutoUpdateMode::Canary,
        founder,
    )
    .with_network(NetworkProfile::Mainnet)
    .with_handover_rules(test_rules);
    assert_eq!(reloaded.build_backing_bps(&target_digest), 9_000);
    assert!(reloaded.is_build_backed(&target_digest));
    assert!(
        reloaded
            .ingest_manifest(&unsigned_manifest.to_manifest_text(), 16)
            .is_ok(),
        "Phase-2 unsigned manifest backed by 20,000 ComputeShare::release_digest miners must be accepted after restart"
    );
    assert!(
        reloaded
            .check_release_installable(&unsigned_manifest, 16, &mainnet_rules)
            .is_ok(),
        "unsigned Phase-2 release must pass full installability gate after grace period"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Regression test (`S4-07`):
/// 1. Past Rotation `#65` (`> MAX_RELEASE_POLICY_CHAIN = 64`), `authority_chain_texts()` emits
///    the `ReleaseAuthorityCheckpoint` text FIRST followed by the active `rotations()`, and a
///    fresh peer ingesting them via `ingest_release_document` converges cleanly to the head!
/// 2. For pruned seal-anchored checkpoints (`compact_and_anchor_authority_chain_pruned`, scaling
///    past Rotation `#4,097` and Year 10), an unanchored forged/pruned checkpoint fails closed,
///    while registering the BFT-certified `SealHeader` + `SealCertificate` enables clean P2P
///    ingestion via `ingest_release_document`!
#[test]
fn s4_07_authority_checkpoint_gossip_syncs_past_rotation_65_and_pruned_seal_anchor() {
    let dir = scratch("s4_07_authority_checkpoint_gossip");
    let founder_seed = [0xD1; 32];
    let founder = ReleaseAuthority::single_signer(&founder_seed);
    let chain_domain = NetworkProfile::Mainnet.chain_domain();

    let mut seeder = NodeSwarmUpdater::open(
        dir.join("seeder"),
        Address([0x91; 32]),
        AutoUpdateMode::Eager,
        founder,
    );

    // Rotation #1: founder -> 2-of-3 multisig M1 at epoch 100.
    let m1_policy = policy(2, &[1, 2, 3]);
    let mut rot1 = ReleasePolicyRotation::draft_at_epoch(
        founder,
        classical(101),
        m1_policy.clone(),
        "rot-1",
        100,
    )
    .unwrap();
    assert!(rot1.sign_as_single_signer(&founder_seed));
    assert_eq!(
        seeder.ingest_release_document(&rot1.to_text(), 100),
        Ok(true)
    );

    // Rotations #2..=#66 (crossing MAX_RELEASE_POLICY_CHAIN = 64 into rolling compaction!).
    let mut cur_authority = rot1.next_authority().unwrap();
    for step in 2..=66u64 {
        let next_classical = classical(100u8.wrapping_add(step as u8));
        let epoch = step * 100;
        let mut rot = ReleasePolicyRotation::draft_at_epoch(
            cur_authority,
            next_classical,
            m1_policy.clone(),
            &format!("rot-{step}"),
            epoch,
        )
        .unwrap();
        let digest = rot.signing_digest();
        let shares: Vec<_> = [1u8, 2, 3]
            .iter()
            .map(|s| {
                m1_policy
                    .sign_share(&mut member(*s), digest.as_bytes())
                    .unwrap()
            })
            .collect();
        let sig = m1_policy.combine_at(&shares, digest.as_bytes(), 3).unwrap();
        assert!(rot.attach_authority_signature(&sig));
        assert_eq!(
            seeder.ingest_release_document(&rot.to_text(), epoch),
            Ok(true)
        );
        cur_authority = rot.next_authority().unwrap();
    }
    assert_eq!(seeder.authority_chain_total_rotations(), 66);
    assert_eq!(seeder.authority_chain_checkpoint().compacted_rotations, 2);

    // 1. `authority_chain_texts()` MUST emit checkpoint FIRST + 64 active rotations (`len == 65`),
    //    and a fresh P2P peer ingesting them via `ingest_release_document` converges to `cur_authority`!
    let gossip_docs = seeder.authority_chain_texts();
    assert_eq!(gossip_docs.len(), 65);
    assert!(
        ReleaseAuthorityCheckpoint::from_text(&gossip_docs[0]).is_some(),
        "first gossiped authority_chain_texts entry past Rotation #65 must be AuthorityCheckpoint"
    );

    let mut fresh_peer = NodeSwarmUpdater::open(
        dir.join("fresh_peer"),
        Address([0x92; 32]),
        AutoUpdateMode::Eager,
        founder,
    );
    for doc in &gossip_docs {
        assert_eq!(fresh_peer.ingest_release_document(doc, 7_000), Ok(true));
    }
    assert_eq!(*fresh_peer.current_release_authority(), cur_authority);
    assert_eq!(fresh_peer.authority_chain_total_rotations(), 66);

    // 2. Seal-anchored PRUNED checkpoint (`compact_and_anchor_authority_chain_pruned`):
    //    `EX-07`: Calling `compact_and_anchor_authority_chain_pruned` WITHOUT a verified on-chain
    //    `SealHeader::extensions` commitment MUST fail closed without wiping `proof_rotations`!
    let anchor_epoch = EpochId(10_000);
    assert!(
        seeder
            .compact_and_anchor_authority_chain_pruned(Hash32::ZERO, anchor_epoch)
            .is_err(),
        "pruning without an on-chain seal commitment must fail closed"
    );
    let preview_ck = seeder.preview_compacted_authority_checkpoint();
    let ck_ext = preview_ck.seal_extension_commitment().to_vec();
    let (seal_committee, seal_header, seal_cert) =
        test_certified_seal_header(&chain_domain, anchor_epoch.0, ck_ext);
    let anchor_seal_id = PreSunsetAnchor::seal_header_id(&chain_domain, &seal_header);
    let pruned_ck = seeder
        .compact_and_anchor_authority_chain_pruned_with_seal(
            &seal_header,
            &seal_cert,
            &chain_domain,
            &seal_committee,
        )
        .expect("verified on-chain seal commitment must authorize pruned compaction");
    assert_eq!(pruned_ck.anchor_seal_hash, Some(anchor_seal_id));
    assert!(pruned_ck.proof_rotations.is_empty());
    assert_eq!(pruned_ck.seal_anchor_epoch, Some(anchor_epoch.0));
    assert_eq!(pruned_ck.compacted_rotations, 66);

    // Add Rotation #67 on top of the pruned seal-anchored checkpoint!
    let mut rot67 = ReleasePolicyRotation::draft_at_epoch(
        cur_authority,
        classical(240),
        m1_policy.clone(),
        "rot-67-post-anchor",
        10_100,
    )
    .unwrap();
    let digest67 = rot67.signing_digest();
    let shares67: Vec<_> = [1u8, 2, 3]
        .iter()
        .map(|s| {
            m1_policy
                .sign_share(&mut member(*s), digest67.as_bytes())
                .unwrap()
        })
        .collect();
    let sig67 = m1_policy
        .combine_at(&shares67, digest67.as_bytes(), 3)
        .unwrap();
    assert!(rot67.attach_authority_signature(&sig67));
    let head_67 = rot67.next_authority().unwrap();
    assert_eq!(
        seeder.ingest_release_document(&rot67.to_text(), 10_100),
        Ok(true)
    );

    let pruned_gossip_docs = seeder.authority_chain_texts();
    assert_eq!(
        pruned_gossip_docs.len(),
        2,
        "pruned checkpoint + 1 active rotation"
    );
    let parsed_pruned = ReleaseAuthorityCheckpoint::from_text(&pruned_gossip_docs[0]).unwrap();
    assert!(parsed_pruned.proof_rotations.is_empty());

    // A peer WITHOUT the BFT seal anchor MUST fail closed on the pruned checkpoint!
    let mut unanchored_peer = NodeSwarmUpdater::open(
        dir.join("unanchored_peer"),
        Address([0x93; 32]),
        AutoUpdateMode::Eager,
        founder,
    );
    assert!(
        unanchored_peer
            .ingest_release_document(&pruned_gossip_docs[0], 10_200)
            .is_err(),
        "unanchored pruned AuthorityCheckpoint must fail closed"
    );

    // Once the peer registers the BFT-certified SealHeader + SealCertificate commitment,
    // `ingest_release_document` verifies and ingests BOTH the pruned checkpoint AND Rotation #67!
    let registered = unanchored_peer
        .register_verified_seal_checkpoint_commitment(
            &seal_header,
            &seal_cert,
            &chain_domain,
            &seal_committee,
        )
        .expect("valid BFT seal commitment must register");
    assert!(registered.contains(&pruned_ck.checkpoint_digest()));
    for doc in &pruned_gossip_docs {
        assert_eq!(
            unanchored_peer.ingest_release_document(doc, 10_200),
            Ok(true)
        );
    }
    assert_eq!(*unanchored_peer.current_release_authority(), head_67);
    assert_eq!(unanchored_peer.authority_chain_total_rotations(), 67);
    // Duplicate re-delivery returns Ok(false).
    assert_eq!(
        unanchored_peer.ingest_release_document(&pruned_gossip_docs[0], 10_200),
        Ok(false)
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Regression test (`S4-08`):
/// 1. `HttpsFallbackSchedule::for_node_at_scale` caps Wave-0 origin seeders at
///    `min(0.01, 64 / max(1, N_est))`, eliminating the `1.7–15.2 Tbps` 1B-node origin herd.
/// 2. Rotating `bitfield_broadcast_cursor` ensures ALL `2,048` connected peers learn our chunks
///    even when 4 new chunks arrive every poll (previously reset to index `0` forever!).
/// 3. Completing `finish_preflight_job` / staging enqueues a 100%-complete `SwarmBitfield`
///    broadcast delivered to ALL connected peers even after `active_download` clears!
#[test]
fn s4_08_https_wave0_scaling_rotating_bitfield_cursor_and_completed_seeder_broadcast() {
    let dir = scratch("s4_08_https_and_bitfield");
    let release_digest = Hash32([0x9E; 32]);
    let build = xcr_primitives::BUILD_NUMBER + 920;

    // 1. Scale-capped Wave 0: at `N_est = 1_000_000_000`, P_wave0 = 64 / 1e9 -> across 20,000
    //    sampled nodes, expected Wave-0 count is 0.00128 (<= 2), NOT ~200 or 100,000!
    //    At `N_est = 6_400`, P_wave0 = min(0.01, 64/6400) = 0.01 (~200 / 20,000).
    let samples = 20_000u32;
    let mut wave0_1b = 0usize;
    let mut wave0_6400 = 0usize;
    for i in 0..samples {
        let nid = Address(xcr_crypto::domain_hash("S4_08.NODE", &[&i.to_le_bytes()]).0);
        let s_1b =
            HttpsFallbackSchedule::for_node_at_scale(&nid, build, &release_digest, 1_000_000_000);
        if s_1b.wave_tier == 0 {
            wave0_1b += 1;
        }
        let s_small = HttpsFallbackSchedule::for_node_at_scale(&nid, build, &release_digest, 6_400);
        if s_small.wave_tier == 0 {
            wave0_6400 += 1;
        }
    }
    assert!(
        wave0_1b <= 2,
        "at 1B scale Wave-0 must cap at ~64 seeders globally (expected ~0 in 20k sample, got {wave0_1b})"
    );
    assert!(
        (140..=260).contains(&wave0_6400),
        "at N_est = 6,400 Wave-0 should be ~1% (~200/20,000), got {wave0_6400}"
    );

    // 2. Rotating `bitfield_broadcast_cursor` reaches ALL 2,048 peers even under continuous
    //    4-chunk/poll arrivals that clear `bitfield_advertised_peers` every poll!
    let seed = [0x7E; 32];
    let authority = ReleaseAuthority::single_signer(&seed);
    let target = other_target();
    let payload = vec![0x5Cu8; NODE_RELEASE_CHUNK_BYTES * 8];
    let art = NodeBinaryArtifact::from_binary(target, &payload, None).unwrap();
    let tree = BinaryChunkTree::build(&payload).unwrap();
    let (manifest, _) = NodeReleaseManifest::sign(
        &seed,
        format!("1.0.{build}.0"),
        build,
        1,
        1,
        None,
        0,
        "S4-08 bitfield rotation test",
        vec![art.clone()],
    )
    .unwrap();

    let mut node = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0xA1; 32]),
        AutoUpdateMode::Canary,
        authority,
    );
    node.set_estimated_network_nodes(1_000_000_000);
    assert_eq!(node.estimated_network_nodes(), 1_000_000_000);
    assert_eq!(
        node.ingest_manifest(&manifest.to_manifest_text(), 1),
        Ok(true)
    );
    let t0 = Instant::now();
    node.active_download = swarm::ActiveSwarmDownload::from_assembler(
        &manifest,
        target,
        SwarmChunkAssembler::from_node_manifest(&manifest, &authority, target).unwrap(),
        &Address([0xA1; 32]),
        1_000_000_000,
        t0,
    );

    // Ingest chunk 0 so `relay_chunks` is non-empty.
    let proof0 = tree.prove(0).unwrap();
    assert_eq!(
        node.ingest_p2p_chunk(
            build,
            target.as_str(),
            0,
            tree.total_chunks(),
            payload[..NODE_RELEASE_CHUNK_BYTES].to_vec(),
            proof0,
        ),
        Ok(false)
    );

    // 2,048 distinct connected peers.
    let peers_2048: Vec<(SocketAddr, u64)> = (0..2_048u16)
        .map(|i| {
            let sock = SocketAddr::from((
                [198, 51, ((i / 200) + 1) as u8, ((i % 200) + 1) as u8],
                10_000 + i,
            ));
            (sock, build)
        })
        .collect();

    let mut notified_peers = BTreeSet::new();
    for poll_idx in 0..128u32 {
        // Simulate 4 new chunks arriving before EVERY SINGLE POLL (which clears
        // `bitfield_advertised_peers`, previously resetting iteration to peer #0 forever!).
        if let Some(dl) = node.active_download.as_mut() {
            dl.chunks_since_last_bitfield_broadcast = 4;
        }
        let msgs = node.poll_swarm_requests_at(
            &peers_2048,
            t0 + Duration::from_millis(u64::from(poll_idx) * 100),
        );
        let bf_peers: Vec<SocketAddr> = msgs
            .iter()
            .filter_map(|(p, m)| matches!(m, P2pMessage::SwarmBitfield { .. }).then_some(*p))
            .collect();
        assert_eq!(
            bf_peers.len(),
            16,
            "poll {poll_idx} must advertise to 16 peers"
        );
        for p in bf_peers {
            notified_peers.insert(p);
        }
    }
    assert_eq!(
        notified_peers.len(),
        2_048,
        "rotating bitfield_broadcast_cursor MUST reach ALL 2,048 connected peers (got {})",
        notified_peers.len()
    );

    // 3. Complete download / `finish_preflight_job` path: when staging finishes and
    //    `active_download` becomes `None`, a 100%-complete `SwarmBitfield` MUST be enqueued and
    //    delivered across ALL connected peers!
    let small_peers: Vec<(SocketAddr, u64)> = peers_2048[..40].to_vec();
    let final_res = node.finalize_assembled_binary(build, target, &art, payload.clone());
    assert!(final_res.is_ok());
    assert!(node.active_download.is_none());
    assert!(
        node.has_pending_seeder_bitfield_broadcast(),
        "completing binary staging must enqueue a 100%-complete SwarmBitfield broadcast"
    );

    let mut complete_notified = BTreeSet::new();
    for step in 0..4u32 {
        let msgs = node
            .poll_swarm_requests_at(&small_peers, t0 + Duration::from_secs(20 + u64::from(step)));
        for (peer, msg) in msgs {
            if let P2pMessage::SwarmBitfield { bitfield } = msg {
                assert_eq!(bitfield.build_number, build);
                assert_eq!(bitfield.total_chunks, tree.total_chunks());
                assert!(
                    (0..tree.total_chunks()).all(|idx| bitfield.has_chunk(idx)),
                    "completed seeder SwarmBitfield must advertise 100% of chunks"
                );
                complete_notified.insert(peer);
            }
        }
    }
    assert_eq!(
        complete_notified.len(),
        small_peers.len(),
        "ALL connected peers must receive our 100%-complete SwarmBitfield after staging"
    );
    assert!(
        !node.has_pending_seeder_bitfield_broadcast(),
        "queue must drain cleanly once all connected peers are notified"
    );

    // 4. Directly exercise `finish_preflight_job` to confirm it ALSO enqueues the complete
    //    100% `SwarmBitfield` broadcast on `Ok(PreflightSuccess)`!
    let build2 = build + 1;
    let local_target = PlatformTarget::current().unwrap_or(target);
    let art2 = NodeBinaryArtifact::from_binary(local_target, &payload, None).unwrap();
    let (manifest2, _) = NodeReleaseManifest::sign(
        &seed,
        format!("1.0.{build2}.0"),
        build2,
        1,
        1,
        None,
        0,
        "S4-08 finish_preflight_job bitfield test",
        vec![art2.clone()],
    )
    .unwrap();
    assert_eq!(
        node.ingest_manifest(&manifest2.to_manifest_text(), 2),
        Ok(true)
    );
    let bdir = node.build_dir(build2);
    fs::create_dir_all(&bdir).unwrap();
    let bin_name = NodeSwarmUpdater::binary_file_name(local_target);
    let final_path = bdir.join(&bin_name);
    let tmp_path =
        crate::binary_swap::create_unique_staging_exe(&bdir, &bin_name, &payload).unwrap();
    let challenge = super::constitution::fresh_challenge();
    let own_lines = super::constitution::node_money_report(&challenge);
    let job = swarm::PreflightJobResult {
        build_number: build2,
        target: local_target,
        final_path,
        tmp_path,
        expected_sha256: art2.sha256,
        assembled: payload.clone(),
        tree: BinaryChunkTree::build(&payload).unwrap(),
        outcome: Ok(swarm::PreflightSuccess {
            first_new_rule: None,
            self_check_stdout: format!("XCR_SELF_CHECK_OK version=1.0.{build2}.0 build={build2}"),
            constitution_challenge: challenge,
            own_constitution_report_lines: own_lines.clone(),
            constitution_report_lines: own_lines,
        }),
    };
    node.active_download = None;
    let finish_res = node.finish_preflight_job(job);
    assert!(
        finish_res.is_ok(),
        "finish_preflight_job failed: {finish_res:?}"
    );
    assert!(
        node.has_pending_seeder_bitfield_broadcast(),
        "finish_preflight_job MUST enqueue a complete SwarmBitfield broadcast"
    );
    let mut preflight_notified = BTreeSet::new();
    for step in 0..4u32 {
        let msgs = node
            .poll_swarm_requests_at(&small_peers, t0 + Duration::from_secs(40 + u64::from(step)));
        for (peer, msg) in msgs {
            if let P2pMessage::SwarmBitfield { bitfield } = msg
                && bitfield.build_number == build2
            {
                assert!((0..bitfield.total_chunks).all(|idx| bitfield.has_chunk(idx)));
                preflight_notified.insert(peer);
            }
        }
    }
    assert_eq!(preflight_notified.len(), small_peers.len());

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`S3-DIFF-REDTEAM` P2 #1 & #6):
/// 1. Failed disk persistence of `authority_chain.txt` propagates `Err(...)` and NEVER mutates
///    `self.chain` across `compact_and_anchor_authority_chain`,
///    `compact_and_anchor_authority_chain_pruned`, and `ingest_authority_checkpoint`.
/// 2. `register_verified_seal_checkpoint_commitment` parses `SealHeader::extensions` by framed
///    record boundaries, rejecting raw `b"XCRC" + 32 bytes` embedded inside unrelated TLV payloads
///    or inside `XCRP` digests while accepting genuine framed `XCRC` commitments.
#[test]
fn authority_chain_persistence_fails_closed_and_seal_ext_rejects_embedded_xcrc() {
    let dir = scratch("p2_handover_persist_and_framed_xcrc");
    let chain_domain = NetworkProfile::Mainnet.chain_domain();

    let founder_seed = [0x17u8; 32];
    let founder = ReleaseAuthority::single_signer(&founder_seed);
    let m1_policy = policy(2, &[1, 2, 3]);

    let mut rot1 =
        ReleasePolicyRotation::draft_at_epoch(founder, classical(18), m1_policy, "rot-1", 50)
            .unwrap();
    assert!(rot1.sign_as_single_signer(&founder_seed));
    let expected_head = rot1.next_authority().unwrap();

    // Build a valid verified checkpoint on a healthy seeder first.
    let mut seeder = NodeSwarmUpdater::open(
        dir.join("seeder"),
        Address([0x21; 32]),
        AutoUpdateMode::Eager,
        founder,
    );
    assert_eq!(
        seeder.ingest_release_document(&rot1.to_text(), 50),
        Ok(true)
    );
    let ck_before_anchor = seeder
        .compact_and_anchor_authority_chain(Hash32::ZERO)
        .expect("healthy persistence must succeed");
    assert_eq!(ck_before_anchor.compacted_rotations, 1);
    let ck_text = ck_before_anchor.to_text();

    // 1. Corrupt target `releases/authority_chain.txt` into a directory so `durable_write` fails
    //    deterministically on every OS (Windows/Linux/macOS): ALL persistence paths MUST return
    //    `Err(...)` and leave `self.chain` completely untouched!
    let mut victim = NodeSwarmUpdater::open(
        dir.join("victim"),
        Address([0x22; 32]),
        AutoUpdateMode::Eager,
        founder,
    );
    assert_eq!(
        victim.ingest_release_document(&rot1.to_text(), 50),
        Ok(true)
    );
    let before_head = *victim.current_release_authority();
    let before_ck = victim.authority_chain_checkpoint();
    assert_eq!(before_head, expected_head);
    assert_eq!(before_ck.compacted_rotations, 0);

    let chain_file = dir
        .join("victim")
        .join("releases")
        .join("authority_chain.txt");
    fs::remove_file(&chain_file).unwrap();
    fs::create_dir_all(&chain_file).unwrap();

    assert!(
        victim
            .compact_and_anchor_authority_chain(Hash32([0xaa; 32]))
            .is_err(),
        "compact_and_anchor_authority_chain must propagate persistence error"
    );
    assert_eq!(
        victim.authority_chain_checkpoint(),
        before_ck,
        "failed compact_and_anchor_authority_chain must not mutate self.chain"
    );

    // Register a verified seal commitment on `victim` so we exercise the disk persistence error path
    // of `compact_and_anchor_authority_chain_pruned` (unanchored calls fail closed even earlier).
    let victim_preview_digest = victim
        .preview_compacted_authority_checkpoint()
        .checkpoint_digest();
    victim.note_trusted_seal_checkpoint_digest(victim_preview_digest, Hash32([0xbb; 32]), 100);
    assert!(
        victim
            .compact_and_anchor_authority_chain_pruned(Hash32([0xbb; 32]), EpochId(100))
            .is_err(),
        "compact_and_anchor_authority_chain_pruned must propagate persistence error"
    );
    assert_eq!(
        victim.authority_chain_checkpoint(),
        before_ck,
        "failed compact_and_anchor_authority_chain_pruned must not mutate self.chain"
    );

    assert!(
        victim.ingest_authority_checkpoint(&ck_text, 60).is_err(),
        "ingest_authority_checkpoint must propagate persistence error"
    );
    assert_eq!(
        victim.authority_chain_checkpoint(),
        before_ck,
        "failed ingest_authority_checkpoint must not mutate self.chain"
    );

    // 2. Framed `SealHeader::extensions` parsing (`S3-DIFF-REDTEAM` P2 #6):
    let mut verifier = NodeSwarmUpdater::open(
        dir.join("verifier"),
        Address([0x23; 32]),
        AutoUpdateMode::Eager,
        founder,
    );
    let spoofed_digest = Hash32([0xde; 32]);
    let real_digest = ck_before_anchor.checkpoint_digest();

    // 2a. Unrelated TLV `[b"XFOO", len=36u32 LE, b"XCRC", spoofed_digest]` MUST NOT register!
    let mut unrelated_tlv = Vec::new();
    unrelated_tlv.extend_from_slice(b"XFOO");
    unrelated_tlv.extend_from_slice(&36u32.to_le_bytes());
    unrelated_tlv.extend_from_slice(&xcr_wire_protocol::release_wire::CHECKPOINT_SEAL_EXT_MAGIC);
    unrelated_tlv.extend_from_slice(spoofed_digest.as_bytes());
    let (comm_a, hdr_a, cert_a) = test_certified_seal_header(&chain_domain, 200, unrelated_tlv);
    let got_a = verifier
        .register_verified_seal_checkpoint_commitment(&hdr_a, &cert_a, &chain_domain, &comm_a)
        .expect("certified seal header verifies");
    assert!(
        got_a.is_empty(),
        "raw XCRC embedded inside unrelated TLV must NOT be accepted, got {got_a:?}"
    );

    // 2b. Unaligned raw prefix + `b"XCRC" || spoofed_digest` MUST NOT register!
    let mut unaligned = vec![0x00u8];
    unaligned.extend_from_slice(&xcr_wire_protocol::release_wire::CHECKPOINT_SEAL_EXT_MAGIC);
    unaligned.extend_from_slice(spoofed_digest.as_bytes());
    let (comm_b, hdr_b, cert_b) = test_certified_seal_header(&chain_domain, 201, unaligned);
    let got_b = verifier
        .register_verified_seal_checkpoint_commitment(&hdr_b, &cert_b, &chain_domain, &comm_b)
        .expect("certified seal header verifies");
    assert!(
        got_b.is_empty(),
        "unaligned XCRC bytes must NOT be accepted, got {got_b:?}"
    );

    // 2c. Framed `XCRP` whose 32-byte digest contains `b"XCRC"` inside its payload, followed by
    //     a genuine framed `XCRC || real_digest`, followed by a trailing unrelated TLV embedding
    //     `b"XCRC" || spoofed_digest`: ONLY `real_digest` is accepted!
    let mut trick_xcrp_digest = [0x11u8; 32];
    trick_xcrp_digest[2..6]
        .copy_from_slice(&xcr_wire_protocol::release_wire::CHECKPOINT_SEAL_EXT_MAGIC);
    let mut framed_combo = Vec::new();
    framed_combo.extend_from_slice(&PreSunsetAnchor::extension_commitment(&Hash32(
        trick_xcrp_digest,
    )));
    framed_combo.extend_from_slice(&ck_before_anchor.seal_extension_commitment());
    framed_combo.extend_from_slice(b"XFOO");
    framed_combo.extend_from_slice(&36u32.to_le_bytes());
    framed_combo.extend_from_slice(&xcr_wire_protocol::release_wire::CHECKPOINT_SEAL_EXT_MAGIC);
    framed_combo.extend_from_slice(spoofed_digest.as_bytes());
    let (comm_c, hdr_c, cert_c) = test_certified_seal_header(&chain_domain, 202, framed_combo);
    let got_c = verifier
        .register_verified_seal_checkpoint_commitment(&hdr_c, &cert_c, &chain_domain, &comm_c)
        .expect("certified seal header verifies");
    assert_eq!(
        got_c,
        vec![real_digest],
        "ONLY the genuine framed XCRC commitment may be accepted"
    );

    // 2d. `RC-CORE-1-03`: Canonical 40-byte `XCRR` structured TLV (`encode_rpo_committee_root_ext_tlv`)
    //     coexists cleanly with `XCRC` in BOTH orders (`[XCRR][XCRC]` and `[XCRC][XCRR]`, plus
    //     with `XCRP`), while truncated TLVs and length-overflow TLVs still fail closed!
    let rpo_root = Hash32([0x5a; 32]);
    let xcrr_tlv = xcr_wire_protocol::p2p::encode_rpo_committee_root_ext_tlv(rpo_root);
    let xcrc_rec = ck_before_anchor.seal_extension_commitment();

    // `[XCRR (40B)][XCRC (36B)]`
    let mut xcrr_then_xcrc = xcrr_tlv.to_vec();
    xcrr_then_xcrc.extend_from_slice(&xcrc_rec);
    let (comm_d, hdr_d, cert_d) = test_certified_seal_header(&chain_domain, 203, xcrr_then_xcrc);
    assert_eq!(
        xcr_wire_protocol::p2p::extract_rpo_committee_root_ext(&hdr_d),
        Some(rpo_root)
    );
    let got_d = verifier
        .register_verified_seal_checkpoint_commitment(&hdr_d, &cert_d, &chain_domain, &comm_d)
        .expect("certified seal header verifies");
    assert_eq!(
        got_d,
        vec![real_digest],
        "[XCRR (40B)][XCRC (36B)] must extract XCRC cleanly"
    );

    // `[XCRC (36B)][XCRR (40B)]`
    let mut xcrc_then_xcrr = xcrc_rec.to_vec();
    xcrc_then_xcrr.extend_from_slice(&xcrr_tlv);
    let (comm_e, hdr_e, cert_e) = test_certified_seal_header(&chain_domain, 204, xcrc_then_xcrr);
    assert_eq!(
        xcr_wire_protocol::p2p::extract_rpo_committee_root_ext(&hdr_e),
        Some(rpo_root)
    );
    let got_e = verifier
        .register_verified_seal_checkpoint_commitment(&hdr_e, &cert_e, &chain_domain, &comm_e)
        .expect("certified seal header verifies");
    assert_eq!(
        got_e,
        vec![real_digest],
        "[XCRC (36B)][XCRR (40B)] must extract XCRC cleanly"
    );

    // Truncated trailing TLV and u32::MAX overflow length fail closed (`vec![]`).
    let mut truncated_tlv = xcrc_rec.to_vec();
    truncated_tlv.extend_from_slice(&xcrr_tlv[..20]);
    let (comm_f, hdr_f, cert_f) = test_certified_seal_header(&chain_domain, 205, truncated_tlv);
    assert!(
        verifier
            .register_verified_seal_checkpoint_commitment(&hdr_f, &cert_f, &chain_domain, &comm_f)
            .expect("certified seal header verifies")
            .is_empty(),
        "truncated trailing TLV must fail closed"
    );

    let mut overflow_tlv = Vec::new();
    overflow_tlv.extend_from_slice(b"XFOO");
    overflow_tlv.extend_from_slice(&u32::MAX.to_le_bytes());
    overflow_tlv.extend_from_slice(&xcrc_rec);
    let (comm_g, hdr_g, cert_g) = test_certified_seal_header(&chain_domain, 206, overflow_tlv);
    assert!(
        verifier
            .register_verified_seal_checkpoint_commitment(&hdr_g, &cert_g, &chain_domain, &comm_g)
            .expect("certified seal header verifies")
            .is_empty(),
        "length-overflow TLV must fail closed"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Adversarial regression (`EX-07` + `HI-29`):
/// 1. A compromised retired founder `K0` (or retired multisig `M1`) signing a LONGER competing
///    checkpoint branch (`K0 -> M_evil_1 -> M_evil_2 -> M_evil_3`) MUST be REJECTED with
///    `RotationRefused::Conflict` over `ingest_release_document` / `ingest_authority_checkpoint`,
///    leaving `self.chain` and `last_custodian_activity_epoch` completely intact!
/// 2. `compact_and_anchor_authority_chain_pruned` WITHOUT a verified on-chain `SealHeader`
///    commitment MUST fail closed WITHOUT overwriting `authority_chain.txt` or wiping
///    `proof_rotations`, while unpruned `compact_and_anchor_authority_chain` continues working!
/// 3. Valid linear checkpoint extension (`K0 -> M1 -> M2 -> M3`) succeeds, advances authority and
///    bounded `last_custodian_activity_epoch`, and survives restart!
#[test]
fn ex_07_retired_key_competing_checkpoint_rejected_pruned_self_wipe_blocked_and_linear_extension_survives_restart()
 {
    let dir = scratch("ex_07_authority_hijack_and_pruned_wipe");
    let chain_domain = NetworkProfile::Mainnet.chain_domain();

    let founder_seed = [0xE7u8; 32];
    let founder = ReleaseAuthority::single_signer(&founder_seed);
    let m1_policy = policy(2, &[11, 12, 13]);
    let evil_policy = policy(2, &[21, 22, 23]);

    // Honest Rotation #1: K0 -> M1 at epoch 100.
    let mut rot1 = ReleasePolicyRotation::draft_at_epoch(
        founder,
        classical(31),
        m1_policy.clone(),
        "honest-rot-1",
        100,
    )
    .unwrap();
    assert!(rot1.sign_as_single_signer(&founder_seed));
    let m1 = rot1.next_authority().unwrap();

    // Honest node ingests K0 -> M1.
    let mut victim = NodeSwarmUpdater::open(
        dir.join("victim"),
        Address([0x51; 32]),
        AutoUpdateMode::Eager,
        founder,
    );
    assert_eq!(
        victim.ingest_release_document(&rot1.to_text(), 100),
        Ok(true)
    );
    assert_eq!(*victim.current_release_authority(), m1);
    assert_eq!(victim.last_custodian_activity_epoch(), 100);

    // 1a. Attacker with compromised retired founder key `K0` builds a LONGER competing chain
    //     `K0 -> Evil1 -> Evil2 -> Evil3` (3 rotations > victim's 1 rotation!) and wraps it in a
    //     cryptographically valid `ReleaseAuthorityCheckpoint`!
    let mut evil_chain = ReleaseAuthorityChain::new(founder);
    let mut evil_rot1 = ReleasePolicyRotation::draft_at_epoch(
        founder,
        classical(41),
        evil_policy.clone(),
        "evil-fork-1",
        110,
    )
    .unwrap();
    assert!(evil_rot1.sign_as_single_signer(&founder_seed));
    assert_eq!(evil_chain.extend(evil_rot1, 110), Ok(true));

    for (step, c_seed, ep) in [(2u64, 42u8, 120u64), (3u64, 43u8, 130u64)] {
        let mut r = ReleasePolicyRotation::draft_at_epoch(
            *evil_chain.head(),
            classical(c_seed),
            evil_policy.clone(),
            &format!("evil-fork-{step}"),
            ep,
        )
        .unwrap();
        let d = r.signing_digest();
        let shares: Vec<_> = [21u8, 22, 23]
            .iter()
            .map(|s| {
                evil_policy
                    .sign_share(&mut member(*s), d.as_bytes())
                    .unwrap()
            })
            .collect();
        let sig = evil_policy.combine_at(&shares, d.as_bytes(), 3).unwrap();
        assert!(r.attach_authority_signature(&sig));
        assert_eq!(evil_chain.extend(r, ep), Ok(true));
    }
    let evil_ck = evil_chain.compact_and_anchor(Hash32::ZERO);
    assert_eq!(evil_ck.compacted_rotations, 3);
    let evil_ck_text = evil_ck.to_text();

    // Attack via BOTH `ingest_release_document` and `ingest_authority_checkpoint` MUST FAIL CLOSED
    // with `RotationRefused::Conflict`!
    let err1 = victim
        .ingest_release_document(&evil_ck_text, 200)
        .expect_err("compromised retired K0 competing checkpoint MUST be rejected");
    assert!(
        err1.contains("RotationRefused::Conflict"),
        "expected Conflict error, got: {err1}"
    );
    let err2 = victim
        .ingest_authority_checkpoint(&evil_ck_text, 200)
        .expect_err("compromised retired K0 competing checkpoint MUST be rejected");
    assert!(
        err2.contains("RotationRefused::Conflict"),
        "expected Conflict error, got: {err2}"
    );
    // Victim's authority and custodian activity epoch MUST remain completely untouched!
    assert_eq!(*victim.current_release_authority(), m1);
    assert_eq!(victim.authority_chain_total_rotations(), 1);
    assert_eq!(victim.last_custodian_activity_epoch(), 100);

    // 1b. Also prove a compromised retired multisig `M1` cannot fork after victim advances to `M2`!
    let mut honest_rot2 = ReleasePolicyRotation::draft_at_epoch(
        m1,
        classical(32),
        m1_policy.clone(),
        "honest-rot-2",
        150,
    )
    .unwrap();
    {
        let d = honest_rot2.signing_digest();
        let shares: Vec<_> = [11u8, 12, 13]
            .iter()
            .map(|s| m1_policy.sign_share(&mut member(*s), d.as_bytes()).unwrap())
            .collect();
        let sig = m1_policy.combine_at(&shares, d.as_bytes(), 3).unwrap();
        assert!(honest_rot2.attach_authority_signature(&sig));
    }
    let m2 = honest_rot2.next_authority().unwrap();
    assert_eq!(
        victim.ingest_release_document(&honest_rot2.to_text(), 150),
        Ok(true)
    );
    assert_eq!(*victim.current_release_authority(), m2);

    let mut retired_m1_fork = ReleaseAuthorityChain::new(founder);
    assert_eq!(retired_m1_fork.extend(rot1.clone(), 100), Ok(true));
    for (step, c_seed, ep) in [(2u64, 52u8, 160u64), (3u64, 53u8, 170u64)] {
        let mut r = ReleasePolicyRotation::draft_at_epoch(
            *retired_m1_fork.head(),
            classical(c_seed),
            m1_policy.clone(),
            &format!("retired-m1-fork-{step}"),
            ep,
        )
        .unwrap();
        let d = r.signing_digest();
        let shares: Vec<_> = [11u8, 12, 13]
            .iter()
            .map(|s| m1_policy.sign_share(&mut member(*s), d.as_bytes()).unwrap())
            .collect();
        let sig = m1_policy.combine_at(&shares, d.as_bytes(), 3).unwrap();
        assert!(r.attach_authority_signature(&sig));
        assert_eq!(retired_m1_fork.extend(r, ep), Ok(true));
    }
    let retired_m1_ck = retired_m1_fork.compact_and_anchor(Hash32::ZERO);
    let err_m1 = victim
        .ingest_release_document(&retired_m1_ck.to_text(), 200)
        .expect_err("retired M1 competing checkpoint MUST be rejected");
    assert!(
        err_m1.contains("RotationRefused::Conflict"),
        "got: {err_m1}"
    );
    assert_eq!(*victim.current_release_authority(), m2);

    // 2. Pruned compaction WITHOUT a verified on-chain `SealHeader::extensions` commitment MUST
    //    fail closed WITHOUT overwriting `authority_chain.txt` or wiping `proof_rotations`!
    let chain_file = dir
        .join("victim")
        .join("releases")
        .join("authority_chain.txt");
    let before_disk_text = fs::read_to_string(&chain_file).unwrap();
    let ordinary_seal = Hash32([0x44; 32]);
    let prune_err = victim
        .compact_and_anchor_authority_chain_pruned(ordinary_seal, EpochId(200))
        .expect_err("unanchored pruned compaction must fail closed");
    assert_eq!(prune_err.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(
        fs::read_to_string(&chain_file).unwrap(),
        before_disk_text,
        "failed pruned compaction must NEVER overwrite authority_chain.txt"
    );

    // Unpruned `compact_and_anchor_authority_chain` MUST still work cleanly and survive restart!
    let unpruned_ck = victim
        .compact_and_anchor_authority_chain(ordinary_seal)
        .expect("unpruned compaction must succeed cleanly");
    assert_eq!(unpruned_ck.proof_rotations.len(), 2);
    let restarted_unpruned = NodeSwarmUpdater::open(
        dir.join("victim"),
        Address([0x51; 32]),
        AutoUpdateMode::Eager,
        founder,
    );
    assert_eq!(*restarted_unpruned.current_release_authority(), m2);
    assert_eq!(restarted_unpruned.authority_chain_total_rotations(), 2);

    // 3. Valid linear checkpoint extension (`K0 -> M1 -> M2 -> M3`) succeeds and survives restart!
    let mut linear_chain = ReleaseAuthorityChain::new(founder);
    assert_eq!(linear_chain.extend(rot1, 100), Ok(true));
    assert_eq!(linear_chain.extend(honest_rot2, 150), Ok(true));
    let mut honest_rot3 = ReleasePolicyRotation::draft_at_epoch(
        m2,
        classical(33),
        m1_policy.clone(),
        "honest-rot-3",
        210,
    )
    .unwrap();
    {
        let d = honest_rot3.signing_digest();
        let shares: Vec<_> = [11u8, 12, 13]
            .iter()
            .map(|s| m1_policy.sign_share(&mut member(*s), d.as_bytes()).unwrap())
            .collect();
        let sig = m1_policy.combine_at(&shares, d.as_bytes(), 3).unwrap();
        assert!(honest_rot3.attach_authority_signature(&sig));
    }
    let m3 = honest_rot3.next_authority().unwrap();
    assert_eq!(linear_chain.extend(honest_rot3, 210), Ok(true));
    let linear_ck = linear_chain.compact_and_anchor(Hash32::ZERO);

    assert_eq!(
        victim.ingest_release_document(&linear_ck.to_text(), 220),
        Ok(true)
    );
    assert_eq!(*victim.current_release_authority(), m3);
    assert_eq!(victim.authority_chain_total_rotations(), 3);
    assert_eq!(victim.last_custodian_activity_epoch(), 210);

    let restarted = NodeSwarmUpdater::open(
        dir.join("victim"),
        Address([0x51; 32]),
        AutoUpdateMode::Eager,
        founder,
    );
    assert_eq!(*restarted.current_release_authority(), m3);
    assert_eq!(restarted.authority_chain_total_rotations(), 3);
    assert_eq!(restarted.last_custodian_activity_epoch(), 210);

    // Also verify `compact_and_anchor_authority_chain_pruned_with_seal` rejects a seal whose
    // extensions do NOT commit to the checkpoint digest, and accepts one that DOES!
    let (bad_comm, bad_hdr, bad_cert) = test_certified_seal_header(&chain_domain, 250, Vec::new());
    assert!(
        victim
            .compact_and_anchor_authority_chain_pruned_with_seal(
                &bad_hdr,
                &bad_cert,
                &chain_domain,
                &bad_comm,
            )
            .is_err(),
        "seal without XCRC commitment must be rejected"
    );
    let preview3 = victim.preview_compacted_authority_checkpoint();
    let (ok_comm, ok_hdr, ok_cert) = test_certified_seal_header(
        &chain_domain,
        251,
        preview3.seal_extension_commitment().to_vec(),
    );
    let pruned3 = victim
        .compact_and_anchor_authority_chain_pruned_with_seal(
            &ok_hdr,
            &ok_cert,
            &chain_domain,
            &ok_comm,
        )
        .expect("seal committing to XCRC digest must authorize pruned compaction");
    assert!(pruned3.proof_rotations.is_empty());
    let restarted_sealed = NodeSwarmUpdater::open_with_sealed_checkpoint(
        dir.join("victim"),
        Address([0x51; 32]),
        AutoUpdateMode::Eager,
        founder,
        &ok_hdr,
        &ok_cert,
        &chain_domain,
        &ok_comm,
    )
    .expect("sealed pruned checkpoint must reload cleanly");
    assert_eq!(*restarted_sealed.current_release_authority(), m3);
    assert_eq!(restarted_sealed.authority_chain_total_rotations(), 3);

    let _ = fs::remove_dir_all(&dir);
}

/// Regression (`HI-29` + `MD-13`):
/// 1. `record_first_new_rule_epoch` and `refuse_build` propagate disk persistence errors fail-closed
///    (never silently dropping I/O errors with `let _ =`).
/// 2. `maybe_backup_testnet_run_with_run` honors operational `current_practice_run` overrides
///    instead of hardcoding frozen `network.run()`.
/// 3. `PendingSeederBitfield::advertised_peers` stays strictly bounded under peer churn /
///    `on_peer_disconnected`, AND `poll_swarm_requests_at` returns drained `out` (NOT `Vec::new()`)
///    even when `active_download` finishes or disappears mid-poll!
#[test]
fn hi_29_safeguard_durability_operational_run_backup_and_md_13_bitfield_cap_and_return_out() {
    let dir = scratch("hi_29_and_md_13");
    let seed = [0x93; 32];
    let authority = ReleaseAuthority::single_signer(&seed);
    let target = other_target();
    let payload = vec![0x33u8; NODE_RELEASE_CHUNK_BYTES * 2];
    let art = NodeBinaryArtifact::from_binary(target, &payload, None).unwrap();
    let build = xcr_primitives::BUILD_NUMBER + 950;
    let (manifest, _) = NodeReleaseManifest::sign(
        &seed,
        format!("1.0.{build}.0"),
        build,
        1,
        1,
        None,
        0,
        "HI-29 & MD-13 test",
        vec![art.clone()],
    )
    .unwrap();

    // 1. Fail-closed durability for `record_first_new_rule_epoch` & `refuse_build`:
    let mut node = NodeSwarmUpdater::open(
        dir.join("node"),
        Address([0x61; 32]),
        AutoUpdateMode::Eager,
        authority,
    );
    let bdir = node.build_dir(build);
    fs::create_dir_all(&bdir).unwrap();
    // Corrupt `first_new_rule_epoch.txt` and `rejected.txt` into directories to force deterministic
    // I/O errors on all OSes.
    fs::create_dir_all(bdir.join("first_new_rule_epoch.txt")).unwrap();
    fs::create_dir_all(bdir.join("rejected.txt")).unwrap();
    assert!(
        node.record_first_new_rule_epoch(build, Some(500)).is_err(),
        "record_first_new_rule_epoch must propagate disk write error"
    );
    assert!(
        node.first_new_rule_epoch(build).is_none(),
        "failed record_first_new_rule_epoch must not mutate in-memory state"
    );
    assert!(
        node.refuse_build(build, "corrupt binary").is_err(),
        "refuse_build must propagate disk write error"
    );
    assert!(
        node.rejected_builds.contains(&build),
        "failed refuse_build persistence must still keep in-memory refusal fail-closed"
    );

    // 2. Operational practice-network run pin in `maybe_backup_testnet_run_with_run`:
    let td = dir.join("testnet-run-data");
    fs::create_dir_all(&td).unwrap();
    fs::write(td.join("credit.wal"), b"wal-bytes").unwrap();
    let mut run_manifest = manifest.clone();
    run_manifest.practice_network_run = 7;
    // When `current_practice_run == 7` (operational override > frozen `PRACTICE_NETWORK_RUN = 5`),
    // NO backup should occur!
    crate::binary_swap::maybe_backup_testnet_run_with_run(
        NetworkProfile::TestnetBeta,
        &td,
        &run_manifest,
        7,
    )
    .unwrap();
    assert!(
        td.join("credit.wal").exists(),
        "must not back up when manifest.practice_network_run <= operational current_practice_run"
    );
    // When `manifest.practice_network_run == 8 > current_practice_run == 7`, backup MUST trigger!
    run_manifest.practice_network_run = 8;
    crate::binary_swap::maybe_backup_testnet_run_with_run(
        NetworkProfile::TestnetBeta,
        &td,
        &run_manifest,
        7,
    )
    .unwrap();
    assert!(
        !td.join("credit.wal").exists(),
        "incrementing past operational run 7 -> 8 must back up old WAL"
    );
    let backed_up = fs::read_dir(&dir).unwrap().flatten().any(|e| {
        e.file_name()
            .to_string_lossy()
            .starts_with("testnet-run-data-run7-backup-")
    });
    assert!(backed_up, "backup directory must embed operational run 7");

    // 3. `MD-13`: `PendingSeederBitfield::advertised_peers` cap, `on_peer_disconnected`, AND
    //    `poll_swarm_requests_at` MUST return drained `out` (not `Vec::new()`) when `active_download`
    //    clears mid-poll!
    let mut swarm_node = NodeSwarmUpdater::open(
        dir.join("swarm"),
        Address([0x62; 32]),
        AutoUpdateMode::Eager,
        authority,
    );
    let build2 = build + 1;
    let (manifest2, _) = NodeReleaseManifest::sign(
        &seed,
        format!("1.0.{build2}.0"),
        build2,
        1,
        1,
        None,
        0,
        "MD-13 seeder bitfield test",
        vec![art.clone()],
    )
    .unwrap();
    assert_eq!(
        swarm_node.ingest_manifest(&manifest2.to_manifest_text(), 10),
        Ok(true)
    );
    // Finalize build2 so a completed seeder bitfield is queued in `pending_seeder_bitfields`.
    assert!(
        swarm_node
            .finalize_assembled_binary(build2, target, &art, payload.clone())
            .is_ok()
    );
    assert!(swarm_node.has_pending_seeder_bitfield_broadcast());

    // Simulate peer churn: 20 peers connect on poll 1, disconnect via `on_peer_disconnected`, and
    // verify `advertised_peers` shrinks cleanly and never grows unboundedly!
    let t0 = Instant::now();
    let batch1: Vec<(SocketAddr, u64)> = (1..=20u16)
        .map(|i| {
            (
                SocketAddr::from(([198, 51, 100, i as u8], 9600 + i)),
                build2,
            )
        })
        .collect();
    let out1 = swarm_node.poll_swarm_requests_at(&batch1, t0);
    assert_eq!(out1.len(), 16, "first poll must emit 16 seeder bitfields");
    assert_eq!(
        swarm_node.pending_seeder_bitfields[0]
            .advertised_peers
            .len(),
        16
    );
    for &(peer, _) in &batch1[..10] {
        swarm_node.on_peer_disconnected(peer);
    }
    assert!(
        swarm_node.pending_seeder_bitfields[0]
            .advertised_peers
            .len()
            <= 16,
        "on_peer_disconnected must evict disconnected peers"
    );

    // Now test the exact `swarm_chunks.rs:1315` fix (`return out` instead of `return Vec::new()`):
    // Enqueue a fresh pending seeder bitfield AND attach an active download whose completed
    // `https_fetch` finishes with valid bytes (or clears `active_download` to `None`), verifying
    // `poll_swarm_requests_at` returns the drained seeder bitfields in `out`!
    let build3 = build2 + 1;
    let (manifest3, _) = NodeReleaseManifest::sign(
        &seed,
        format!("1.0.{build3}.0"),
        build3,
        1,
        1,
        None,
        0,
        "MD-13 return out test",
        vec![art.clone()],
    )
    .unwrap();
    assert_eq!(
        swarm_node.ingest_manifest(&manifest3.to_manifest_text(), 11),
        Ok(true)
    );
    swarm_node.pending_seeder_bitfields.clear();
    let bf = SwarmBitfieldWire::new(build2, target.as_str().to_owned(), 2).unwrap();
    swarm_node
        .pending_seeder_bitfields
        .push(swarm::PendingSeederBitfield {
            build_number: build2,
            target,
            bitfield: bf,
            advertised_peers: BTreeSet::new(),
            cursor: 0,
        });
    swarm_node.active_download = swarm::ActiveSwarmDownload::from_assembler(
        &manifest3,
        target,
        SwarmChunkAssembler::from_node_manifest(&manifest3, &authority, target).unwrap(),
        &Address([0x62; 32]),
        0,
        t0,
    );
    // Attach a pre-completed `HttpsFetch` returning valid `payload`, which causes
    // `finalize_assembled_binary` to clear `active_download = None` mid-poll!
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    tx.send(Ok(payload)).unwrap();
    swarm_node.active_download.as_mut().unwrap().https_fetch =
        Some(https_fallback::HttpsFetch::from_receiver_for_test(rx));
    let peers_small: Vec<(SocketAddr, u64)> = batch1[..4].to_vec();
    let drained_msgs = swarm_node.poll_swarm_requests_at(&peers_small, t0 + Duration::from_secs(1));
    assert!(
        drained_msgs.iter().any(|(_, m)| matches!(
            m,
            P2pMessage::SwarmBitfield { bitfield } if bitfield.build_number == build2
        )),
        "poll_swarm_requests_at MUST return drained seeder bitfields in `out` even when active_download clears"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// `[RB1-H1]` (`EX-07`): Adversarial regression tests for `handover.rs`:
/// 1. A peer sending a seal-anchored `ReleaseAuthorityCheckpoint` with partial `proof_rotations`
///    (`proof_rotations.len() == n < compacted_rotations`) MUST NOT panic in
///    `verify_checkpoint_prefix_continuity` (previously panicked at `checkpoint.proof_rotations[n]`):
///    direct `verify_checkpoint_prefix_continuity` returns `Err(Conflict)`, and
///    `ingest_sealed_authority_checkpoint` strips the partial `proof_rotations` before persisting.
/// 2. Forged `proof_rotations` attached to a trusted-digest checkpoint are stripped before
///    persisting `authority_chain.txt` so reloading from the sealed checkpoint NEVER resets
///    `self.chain` back to `root`.
#[test]
fn rb1_h1_partial_and_forged_proof_rotations_never_panic_or_reset_chain_on_restart() {
    let dir_a = scratch("rb1_h1_partial_oob");
    let dir_b = scratch("rb1_h1_forged_trusted");
    let founder_seed = [0x91; 32];
    let founder = ReleaseAuthority::single_signer(&founder_seed);
    let chain_domain = NetworkProfile::Mainnet.chain_domain();

    // Build a legitimate 2-rotation authority chain: founder -> M1 -> M2.
    let m1_policy = policy(2, &[1, 2, 3]);
    let mut rot1 = ReleasePolicyRotation::draft_at_epoch(
        founder,
        classical(10),
        m1_policy.clone(),
        "rot1 founder -> M1",
        10,
    )
    .unwrap();
    assert!(rot1.sign_as_single_signer(&founder_seed));
    let m1_auth = rot1.next_authority().unwrap();

    let m2_policy = policy(2, &[1, 2, 4]);
    let mut rot2 = ReleasePolicyRotation::draft_at_epoch(
        m1_auth,
        classical(20),
        m2_policy.clone(),
        "rot2 M1 -> M2",
        20,
    )
    .unwrap();
    {
        let d = rot2.signing_digest();
        let shares: Vec<_> = [1u8, 2, 3]
            .iter()
            .map(|s| m1_policy.sign_share(&mut member(*s), d.as_bytes()).unwrap())
            .collect();
        let sig = m1_policy.combine_at(&shares, d.as_bytes(), 3).unwrap();
        assert!(rot2.attach_authority_signature(&sig));
    }
    let m2_auth = rot2.next_authority().unwrap();

    let mut full_chain = ReleaseAuthorityChain::new(founder);
    full_chain.extend(rot1.clone(), 10).unwrap();
    full_chain.extend(rot2.clone(), 20).unwrap();
    let base_ck = full_chain.compact_and_anchor(Hash32::ZERO);

    // Create a genuine BFT-certified SealHeader committing to `base_ck.checkpoint_digest()` (`XCRC`).
    let ext = base_ck.seal_extension_commitment().to_vec();
    let (committee, seal_header, seal_cert) = test_certified_seal_header(&chain_domain, 25, ext);
    let seal_id = PreSunsetAnchor::seal_header_id(&chain_domain, &seal_header);
    let mut anchored_ck = base_ck.pruned_for_seal_anchor_at_epoch(seal_id, EpochId(25));
    assert_eq!(anchored_ck.compacted_rotations, 2);
    assert!(anchored_ck.proof_rotations.is_empty());

    // === Part (a): Peer attaches ONLY `n = 1` proof_rotation when `cur_total = 1` and `ck_total = 2`! ===
    // Previously `verify_checkpoint_prefix_continuity` checked `proof_rotations.len() < overlap`
    // (`1 < 1` == false) and then panicked indexing `checkpoint.proof_rotations[1]`!
    let mut partial_ck = anchored_ck.clone();
    partial_ck.proof_rotations = vec![rot1.clone()];

    let mut victim_a = NodeSwarmUpdater::open(
        dir_a.clone(),
        Address([0x31; 32]),
        AutoUpdateMode::Eager,
        founder,
    );
    assert_eq!(
        victim_a.ingest_policy_rotation(&rot1.to_text(), 10),
        Ok(true)
    );
    assert_eq!(victim_a.chain.total_rotations(), 1);

    // 1. Direct prefix continuity check MUST reject partial `proof_rotations` with `Err` (ZERO panic!).
    assert!(
        victim_a
            .verify_checkpoint_prefix_continuity(&partial_ck)
            .is_err(),
        "RB1-H1: partial proof_rotations (len 1 < ck_total 2) must fail closed without OOB panic"
    );

    // 2. `ingest_sealed_authority_checkpoint` with partial `proof_rotations` strips them cleanly
    //    (since `verify_checkpoint_against_root` fails) and advances to `m2_auth` without panicking!
    let partial_text = partial_ck.to_text();
    assert_eq!(
        victim_a.ingest_sealed_authority_checkpoint(
            &partial_text,
            &seal_header,
            &seal_cert,
            &chain_domain,
            &committee,
            25,
        ),
        Ok(true)
    );
    assert_eq!(*victim_a.current_release_authority(), m2_auth);
    assert!(
        victim_a
            .authority_chain_checkpoint()
            .proof_rotations
            .is_empty(),
        "RB1-H1: partial proof_rotations must be stripped before persisting authority_chain.txt"
    );

    // === Part (b): Forged `proof_rotations` attached to a trusted-digest checkpoint ===
    let mut forged_rot = rot2.clone();
    if let Some(first_byte) = forged_rot.authority_sig.first_mut() {
        *first_byte ^= 0xFF;
    }
    anchored_ck.proof_rotations = vec![rot1.clone(), forged_rot];
    let forged_text = anchored_ck.to_text();

    let mut victim_b = NodeSwarmUpdater::open(
        dir_b.clone(),
        Address([0x32; 32]),
        AutoUpdateMode::Eager,
        founder,
    );
    assert_eq!(
        victim_b.ingest_policy_rotation(&rot1.to_text(), 10),
        Ok(true)
    );
    victim_b.note_trusted_seal_checkpoint_digest(anchored_ck.checkpoint_digest(), seal_id, 25);

    // Ingesting via trusted-digest path MUST strip the forged `proof_rotations` so they are NEVER
    // persisted to `authority_chain.txt`!
    assert_eq!(
        victim_b.ingest_authority_checkpoint(&forged_text, 25),
        Ok(true)
    );
    assert_eq!(*victim_b.current_release_authority(), m2_auth);
    assert!(
        victim_b
            .authority_chain_checkpoint()
            .proof_rotations
            .is_empty(),
        "RB1-H1: forged proof_rotations MUST be stripped on trusted-digest ingest"
    );
    let persisted_text = fs::read_to_string(dir_b.join("releases").join("authority_chain.txt"))
        .expect("authority_chain.txt written");
    let persisted_ck = ReleaseAuthorityCheckpoint::from_text(&persisted_text)
        .expect("persisted checkpoint parses");
    assert!(
        persisted_ck.proof_rotations.is_empty(),
        "RB1-H1: forged proof_rotations must never reach authority_chain.txt"
    );
    drop(victim_b);

    // Restarting from the sealed checkpoint MUST restore `m2_auth` cleanly (NEVER reset to `founder`)!
    let mut restarted_b = NodeSwarmUpdater::open(
        dir_b.clone(),
        Address([0x32; 32]),
        AutoUpdateMode::Eager,
        founder,
    );
    let reloaded_head = restarted_b
        .reload_authority_chain_from_sealed_checkpoint(
            &seal_header,
            &seal_cert,
            &chain_domain,
            &committee,
        )
        .expect("restarting from cleaned sealed checkpoint must succeed");
    assert_eq!(
        *reloaded_head, m2_auth,
        "RB1-H1: restart must preserve M2 head and NEVER reset self.chain to founder root"
    );

    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

/// Regression test (`DA-C2 TG-5`): tampered Merkle chunk proofs (bit-flipped chunk payload,
/// bit-flipped sibling proof hash, truncated/extra proof sibling, and cross-chunk proof swap) MUST
/// be rejected on BOTH `ingest_p2p_chunk_from` AND `ingest_rpc_seed_chunk`, penalizing the bad P2P
/// peer without corrupting the active download so genuine chunks subsequently complete cleanly.
#[test]
fn da_c2_tg5_tampered_merkle_chunk_proofs_rejected_on_p2p_and_rpc_without_corrupting_download() {
    let dir = scratch("da_c2_tg5_merkle_chunk_reject");
    let p0 = policy(2, &[1, 2, 3]);
    let root = ReleaseAuthority::threshold(classical(9), &p0).unwrap();
    let target = PlatformTarget::current().unwrap_or(PlatformTarget::LinuxX86_64);
    let target_str = target.as_str().to_owned();
    let next_build = xcr_primitives::BUILD_NUMBER + 91;

    // Build a multi-chunk payload (3 full 32 KiB chunks + partial tail = 4 chunks, Merkle depth 2).
    let payload: Vec<u8> = (0..(NODE_RELEASE_CHUNK_BYTES * 3 + 1_337))
        .map(|i| ((i * 37 + 11) & 0xff) as u8)
        .collect();
    let art = NodeBinaryArtifact::from_binary(target, &payload, None).unwrap();
    let tree = BinaryChunkTree::build(&payload).unwrap();
    assert_eq!(tree.total_chunks(), 4);

    let (mut m, _) = NodeReleaseManifest::sign(
        &[9; 32],
        format!("0.9.{next_build}.0"),
        next_build,
        1,
        1,
        None,
        0,
        "tg5-merkle-test",
        vec![art],
    )
    .unwrap();
    let digest = m.authority_signing_digest();
    let shares: Vec<_> = [1u8, 2]
        .iter()
        .map(|s| p0.sign_share(&mut member(*s), digest.as_bytes()).unwrap())
        .collect();
    let sig = p0.combine(&shares, digest.as_bytes()).unwrap();
    assert!(m.attach_authority_signature(&root, &sig));
    let manifest_text = m.to_manifest_text();

    let chunk_slice = |idx: u32| -> Vec<u8> {
        let start = idx as usize * NODE_RELEASE_CHUNK_BYTES;
        let end = ((idx as usize + 1) * NODE_RELEASE_CHUNK_BYTES).min(payload.len());
        payload[start..end].to_vec()
    };

    // --- Part 1: P2P swarm chunk ingestion (`ingest_p2p_chunk_from`) ---
    let mut p2p_node = NodeSwarmUpdater::open(
        dir.join("p2p"),
        Address([0x71; 32]),
        AutoUpdateMode::StageOnly,
        root,
    );
    assert_eq!(p2p_node.ingest_manifest(&manifest_text, 10), Ok(true));
    assert!(p2p_node.active_download.is_some());

    let bad_peer: SocketAddr = "198.51.100.55:9501".parse().unwrap();
    let good_peer: SocketAddr = "198.51.100.56:9501".parse().unwrap();
    let c0_bytes = chunk_slice(0);
    let c0_proof = tree.prove(0).unwrap();
    let c1_proof = tree.prove(1).unwrap();
    assert!(!c0_proof.is_empty());

    // (a) Bit-flipped chunk payload byte with valid proof -> rejected!
    let mut bad_payload = c0_bytes.clone();
    bad_payload[17] ^= 0x80;
    assert!(
        p2p_node
            .ingest_p2p_chunk_from(
                Some(bad_peer),
                next_build,
                &target_str,
                0,
                4,
                bad_payload,
                c0_proof.clone(),
            )
            .is_err()
    );

    // (b) Bit-flipped Merkle sibling hash with valid chunk bytes -> rejected!
    let mut bad_proof = c0_proof.clone();
    bad_proof[0].0[0] ^= 0x01;
    assert!(
        p2p_node
            .ingest_p2p_chunk_from(
                Some(bad_peer),
                next_build,
                &target_str,
                0,
                4,
                c0_bytes.clone(),
                bad_proof,
            )
            .is_err()
    );

    // (c) Truncated proof -> rejected!
    let mut short_proof = c0_proof.clone();
    short_proof.pop();
    assert!(
        p2p_node
            .ingest_p2p_chunk_from(
                Some(bad_peer),
                next_build,
                &target_str,
                0,
                4,
                c0_bytes.clone(),
                short_proof,
            )
            .is_err()
    );

    // (d) Cross-chunk proof swap (chunk 0 bytes paired with chunk 1's proof) -> rejected!
    assert!(
        p2p_node
            .ingest_p2p_chunk_from(
                Some(bad_peer),
                next_build,
                &target_str,
                0,
                4,
                c0_bytes.clone(),
                c1_proof.clone(),
            )
            .is_err()
    );

    // Bad peer must now be penalized while all 4 chunks remain cleanly downloadable from good_peer.
    let dl = p2p_node.active_download.as_ref().unwrap();
    assert!(
        dl.peer_penalties.contains_key(&bad_peer),
        "bad chunk peer must be penalized"
    );
    assert!(dl.relay_chunks.is_empty());

    // Deliver genuine chunks 0..4 from good_peer -> assembly completes cleanly!
    for idx in 0..4u32 {
        let done = p2p_node
            .ingest_p2p_chunk_from(
                Some(good_peer),
                next_build,
                &target_str,
                idx,
                4,
                chunk_slice(idx),
                tree.prove(idx).unwrap(),
            )
            .expect("genuine P2P chunk must verify");
        assert_eq!(done, idx == 3);
    }
    assert!(p2p_node.active_download.is_none());

    // --- Part 2: Operator/CI RPC chunk ingestion (`ingest_rpc_seed_chunk`) ---
    let mut rpc_node = NodeSwarmUpdater::open(
        dir.join("rpc"),
        Address([0x72; 32]),
        AutoUpdateMode::Off,
        root,
    );
    let mut bad_rpc_proof = c0_proof.clone();
    bad_rpc_proof[0].0[31] ^= 0xff;
    let bad_wire = SeedNodeReleaseChunkWire {
        manifest_text: manifest_text.clone(),
        target: target_str.clone(),
        chunk_index: 0,
        total_chunks: 4,
        chunk_bytes: c0_bytes,
        merkle_proof: bad_rpc_proof,
    };
    let err = rpc_node
        .ingest_rpc_seed_chunk(&bad_wire, 10)
        .expect_err("tampered RPC chunk Merkle proof must be rejected");
    assert!(err.contains("Merkle proof verification failed"), "{err}");

    // Genuine chunks 0..4 over RPC seed and finalize cleanly afterwards!
    for idx in 0..4u32 {
        let wire = SeedNodeReleaseChunkWire {
            manifest_text: if idx == 0 {
                manifest_text.clone()
            } else {
                String::new()
            },
            target: target_str.clone(),
            chunk_index: idx,
            total_chunks: 4,
            chunk_bytes: chunk_slice(idx),
            merkle_proof: tree.prove(idx).unwrap(),
        };
        let (_, complete, _) = rpc_node
            .ingest_rpc_seed_chunk(&wire, 10)
            .expect("genuine RPC chunk must verify");
        assert_eq!(complete, idx == 3);
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Regression test (`DA-C2 TG-5`): exercises real atomic executable swap
/// (`install_staged_executable_for_test`), mid-swap crash rollback, fail-closed refusal on a
/// tampered `.prev` backup hash, and crash-loop rollback with durable build quarantine in
/// `rolled_back.txt` + `rejected.txt`.
#[test]
fn da_c2_tg5_mid_swap_crash_tampered_prev_refusal_and_quarantine_rollback() {
    let dir = scratch("da_c2_tg5_mid_swap_rollback");
    let old_bytes = b"STABLE-BUILD-100-IMAGE".to_vec();
    let new_bytes = b"CRASHING-BUILD-101-IMAGE".to_vec();
    let target_build = xcr_primitives::BUILD_NUMBER + 92;

    // 1. Perform a real atomic staged executable swap and verify `.prev`, hash, and armed guard.
    let s1 = dir.join("real_swap_and_crash_loop");
    fs::create_dir_all(&s1).unwrap();
    let exe1 = s1.join("xcr-console.exe");
    fs::write(&exe1, &old_bytes).unwrap();

    let installed =
        binary_swap::install_staged_executable_for_test(&exe1, &new_bytes, &s1, target_build)
            .expect("atomic staged swap must succeed");
    assert_eq!(installed, exe1);
    assert_eq!(fs::read(&exe1).unwrap(), new_bytes);
    assert_eq!(
        fs::read(s1.join("xcr-console.exe.prev")).unwrap(),
        old_bytes
    );
    assert!(s1.join(PREV_IMAGE_HASH_FILE).exists());
    let guard_txt = fs::read_to_string(s1.join(BOOT_GUARD_FILE)).unwrap();
    assert!(guard_txt.contains("state=armed"), "{guard_txt}");
    assert!(
        guard_txt.contains(&format!("target_build={target_build}")),
        "{guard_txt}"
    );

    // 2. Crash-loop rollback: 2 failed startups trigger rollback on the 3rd boot, restoring
    //    `old_bytes` AND durably quarantining `target_build` in `releases/rolled_back.txt` and
    //    `releases/build-<N>/rejected.txt` before clearing `update_boot_guard.txt`.
    assert_eq!(rollback_unhealthy_boot_path(&s1, &exe1).unwrap(), None);
    assert_eq!(rollback_unhealthy_boot_path(&s1, &exe1).unwrap(), None);
    let restored = rollback_unhealthy_boot_path(&s1, &exe1)
        .unwrap()
        .expect("3rd startup after 2 crashes must roll back to previous binary");
    assert_eq!(restored, exe1);
    assert_eq!(fs::read(&exe1).unwrap(), old_bytes);
    assert!(!s1.join(BOOT_GUARD_FILE).exists());

    let rolled_back_txt = fs::read_to_string(s1.join("releases").join("rolled_back.txt")).unwrap();
    assert!(
        rolled_back_txt.contains(&target_build.to_string()),
        "rolled_back.txt must quarantine crashing build {target_build}: {rolled_back_txt}"
    );
    assert!(
        s1.join("releases")
            .join(format!("build-{target_build}"))
            .join("rejected.txt")
            .exists(),
        "build rejected.txt marker must be persisted on crash rollback"
    );

    // 3. Mid-swap crash with TAMPERED `.prev` backup: `recover_interrupted_swap` /
    //    `rollback_unhealthy_boot_path` MUST fail closed with InvalidData rather than restoring
    //    unverified bytes over `cur_exe`!
    let s2 = dir.join("tampered_prev_mid_swap");
    fs::create_dir_all(&s2).unwrap();
    let exe2 = s2.join("xcr-console.exe");
    let prev2 = s2.join("xcr-console.exe.prev");
    binary_swap::store_prev_image_hash(&s2, &old_bytes).unwrap();
    fs::write(&prev2, b"TAMPERED-EVIL-PREV-BYTES").unwrap();
    fs::write(
        s2.join(BOOT_GUARD_FILE),
        format!("target_build={target_build}\nattempts=0\nstate=swapping\n"),
    )
    .unwrap();
    assert!(!exe2.exists());
    let err = rollback_unhealthy_boot_path(&s2, &exe2)
        .expect_err("tampered .prev backup during mid-swap recovery MUST fail closed");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(
        !exe2.exists(),
        "tampered .prev bytes must never be written to cur_exe"
    );

    let _ = fs::remove_dir_all(&dir);
}
