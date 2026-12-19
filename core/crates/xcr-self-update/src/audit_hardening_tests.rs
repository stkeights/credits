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

    // Even after chunk 0 succeeds (assembler has received 1 chunk!), stalling for > 10s still arms
    // `https_attempted` (preventing 1-chunk trickle eclipse!).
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
    dl.last_progress_at = Instant::now() - Duration::from_secs(11);
    // Point curl at a non-existent binary so no network call occurs; we only assert fallback armed.
    leecher.curl_program = dir.join("no-such-curl").into_os_string();
    let _ = leecher.poll_swarm_requests(&[]);
    assert!(
        leecher.active_download.as_ref().unwrap().https_attempted,
        "HTTPS fallback must trigger on stall even when verified_chunks is non-empty"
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
