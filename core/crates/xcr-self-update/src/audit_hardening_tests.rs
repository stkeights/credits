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

    let m = signed_manifest(9, &p0, &[1, 2], build, higher_ver, None);
    assert_eq!(node.ingest_manifest(&m.to_manifest_text(), 5), Ok(true));
    let staged = dir.join("staged-locked");
    fs::write(&staged, b"bin").unwrap();
    node.staged_verified_exes.insert(build, staged);
    node.pass_safeguards_for_test(build, 5);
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
    let constitution_lines = super::constitution::node_money_report(&Hash32([0x33; 32]));
    updater.record_preflight_evidence(build, self_check_stdout, constitution_lines);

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

    // After shadow passes at epoch 10, determine this node's exact deterministic unlock epoch.
    updater.pass_safeguards_for_test(build, 10);
    let schedule = updater
        .rollout_gate_for(&manifest, 10)
        .schedule_for_node(&Address([0x55; 32]), &manifest.reproducible_build_hash())
        .unwrap();
    if schedule.unlock_unix > 10 {
        assert!(matches!(
            updater.authorize_swap(build, schedule.unlock_unix - 1, &rules),
            Err(SwapAuthorizationError::RolloutGateNotSatisfied(
                RolloutGateRefused::RolloutWaveNotOpen { .. }
            ))
        ));
    }

    // At unlock epoch, all 5 gates pass and mint the sealed `MaySwapBinary` token.
    let (ready_path, ready_manifest, token) = updater
        .ready_to_apply_authorized(schedule.unlock_unix, &rules, &[])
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
        updater.authorize_swap(build, schedule.unlock_unix, &rules),
        Err(SwapAuthorizationError::TrialConductNotHealthy(
            TrialVerdict::Rollback(TrialRollbackReason::MoneyRuleBroken)
        ))
    ));
    assert!(
        updater
            .ready_to_apply(schedule.unlock_unix, &rules, &[])
            .is_none()
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Stress Audit `[S3-03]`:
/// 1. A `founder -> M1` rotation signed with `draft_at_epoch` before Year 10 survives restarts at
///    Year 10 (`5,256,000`), Year 100 (`52,560,000`), and Year 1,000 (`525,600,000`) without
///    collapsing back to the expired founder key!
/// 2. Extending the chain through **70 sequential rotations (`> MAX_RELEASE_POLICY_CHAIN = 64`)**
///    auto-compacts into `XCR_RELEASE_AUTHORITY_CHECKPOINT_V1` without ever hitting `ChainFull`,
///    and survives restarts + explicit `compact_and_anchor_authority_chain`!
#[test]
fn thousand_year_handover_survives_year10_100_1000_and_over_64_rotations() {
    let dir = scratch("s3_03_1000_year_handover");
    let founder_seed = [0xA1; 32];
    let founder = ReleaseAuthority::single_signer(&founder_seed);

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

    // Advance compute window to Year 10, restart, and prove M1 survives Year-10 restart!
    node.record_sealed_epoch_work_tally(EpochReleaseWorkTally::new(year_10, 1_000, vec![]));
    drop(node);
    let mut node = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x11; 32]),
        AutoUpdateMode::Eager,
        founder,
    );
    assert_eq!(
        *node.current_release_authority(),
        m1_head,
        "Year-10 restart must NOT self-lobotomize founder -> M1 back to expired founder key"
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

    // Restart at Year 1,000+ (`525,690,000`): checkpointed chain reloads identically!
    drop(node);
    let mut reloaded = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x11; 32]),
        AutoUpdateMode::Eager,
        founder,
    );
    assert_eq!(*reloaded.current_release_authority(), year_1000_head);
    assert_eq!(reloaded.authority_chain_total_rotations(), 70);
    assert_eq!(reloaded.authority_chain_checkpoint().compacted_rotations, 6);

    // Explicit `compact_and_anchor_authority_chain` persists anchor seal hash across restart!
    let anchor = Hash32([0xEE; 32]);
    let ck = reloaded.compact_and_anchor_authority_chain(anchor);
    assert_eq!(ck.compacted_rotations, 70);
    assert_eq!(ck.anchor_seal_hash, Some(anchor));
    assert!(reloaded.authority_chain_texts().is_empty());
    drop(reloaded);

    let anchored_reloaded = NodeSwarmUpdater::open(
        dir.clone(),
        Address([0x11; 32]),
        AutoUpdateMode::Eager,
        founder,
    );
    assert_eq!(
        *anchored_reloaded.current_release_authority(),
        year_1000_head
    );
    assert_eq!(anchored_reloaded.authority_chain_total_rotations(), 70);
    assert_eq!(
        anchored_reloaded
            .authority_chain_checkpoint()
            .anchor_seal_hash,
        Some(anchor)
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

    let target = other_target();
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

    // Stage & pass safeguards -> `ready_to_apply` succeeds for the unsigned Phase-2 build!
    let staged = dir.join("staged-unsigned-phase2");
    fs::write(&staged, &payload).unwrap();
    reloaded
        .staged_verified_exes
        .insert(build_num, staged.clone());
    reloaded.pass_safeguards_for_test(build_num, ready_epoch);
    let (applied_path, applied_manifest) = reloaded
        .ready_to_apply(ready_epoch, &mainnet_rules, &[])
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
        ActiveSwarmDownload::from_assembler(&manifest, target, asm, &Address([0x44; 32]), t0);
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
