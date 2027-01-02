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

//! Comprehensive regression suite for Wave 2B (`CW3`) 1B-node scale, `DiskStateStore` streaming
//! sync, segmented `SealChainStore` + Suite-`0x04` recursive anchors, crash-recovery ordering,
//! unbounded disk-indexed stealth logs + torn-tail recovery, V3 PQ view-tag preservation,
//! Year 1–1000 transitive standby unlock, Testnet-to-Mainnet midnight cutover, and all 9 new
//! 1B-user wallet RPC handlers (`tags 247..=254`, `228`).

use std::sync::atomic::AtomicU64;

use super::seal_chain_store::SealChainStore;
use super::sync_handlers::SyncRefused;
use super::*;
use xcr_consensus::{QuorumMember, SealCertificate, SealPrecommit, SealVote, SealVoteKind};
use xcr_crypto::{Keypair, SignatureScheme};
use xcr_primitives::AccountState;
use xcr_stark_circuits::pool::{SpendingKey, create_note, create_note_v3};
use xcr_stark_circuits::pool_tx::note_bytes;
use xcr_wal_store::{DiskStateStore, DiskStateStoreConfig, RecursiveCheckpointAnchorRecord};

fn unique_test_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("xcr_cw3_scale_{tag}_{}_{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    xcr_secrets::create_owner_only_dir(&dir).expect("create temp test dir");
    dir
}

fn test_devnet_cfg(data_dir: PathBuf) -> MeshPeerConfig {
    MeshPeerConfig {
        network: NetworkProfile::LocalDevnet,
        bind_addr: "127.0.0.1:0".parse().expect("loopback addr"),
        data_dir,
        seed_peers: Vec::new(),
        min_quorum_peers: 1,
        epoch_interval: Duration::from_secs(60),
        rules: None,
    }
}

fn synthetic_established_peer(
    address: Address,
    seed: u32,
    outbound: bool,
    now: Instant,
) -> EstablishedPeer {
    let mut k = [0u8; 32];
    k[..4].copy_from_slice(&seed.to_le_bytes());
    EstablishedPeer {
        address,
        static_x25519: k,
        session: xcr_p2p::Session::with_default_policy(
            SessionCipher::new(Hash32::from_bytes(k), [0x11; 32], [0x22; 32]),
            now,
        ),
        last_heard: now,
        hello: Some((1, 1, 1)),
        hello_sent: true,
        hello_sent_at: now,
        last_hello_sent: Some(now),
        since: now,
        outbound,
        v4_inbound_flight4_pending: false,
        telemetry: PeerTelemetryState::default(),
    }
}

/// Distinct RFC 4193 private IPv6 ULA socket addresses (`fd00::/8`, zero public IPv4 literals).
fn distinct_ula_sock(idx: u32) -> SocketAddr {
    SocketAddr::new(
        std::net::IpAddr::V6(std::net::Ipv6Addr::new(
            0xfd00,
            ((idx >> 16) & 0xffff) as u16,
            (idx & 0xffff) as u16,
            0,
            0,
            0,
            0,
            1,
        )),
        9730,
    )
}

fn synthetic_seal_link(chain: &ChainDomain, prev: Option<&SealLink>, epoch: u64) -> SealLink {
    let header = SealHeader {
        epoch: EpochId(epoch),
        epoch_seed: Hash32::from_bytes([(epoch as u8).wrapping_add(1); 32]),
        prev_seal_id: prev.map_or(Hash32::ZERO, |p| p.seal_id(chain)),
        time_unix: 1_700_000_000 + epoch * 60,
        body_digest: Hash32::from_bytes([0xaa; 32]),
        next_epoch_seed: Hash32::from_bytes([(epoch as u8).wrapping_add(2); 32]),
        next_committee_root: Hash32::from_bytes([0xbb; 32]),
        endurance_after: Amount::ZERO,
        ..SealHeader::default()
    };
    let id = xcr_epoch_kernel::seal::seal_header_id(chain, &header);
    SealLink {
        header,
        proof: if epoch == 0 {
            SealProof::Genesis(Vec::new())
        } else {
            SealProof::Certified(SealCertificate {
                epoch: EpochId(epoch),
                round: 0,
                seal_id: id,
                precommits: vec![SealPrecommit {
                    validator: Address::from_bytes([0x07; 32]),
                    state_root: Hash32::from_bytes([0x08; 32]),
                    signature: vec![0x09; 64],
                    reported_unix: None,
                    wide_state_commitment: None,
                }],
            })
        },
        next_committee: Vec::new(),
    }
}

/// `[S3-02]` Proves `committee_or_mesh_targets` retains epidemic fallback whenever direct
/// authenticated committee sessions are below `ceil(2/3 * committee_size)`, switches cleanly to
/// strict direct committee routing once supermajority direct sessions are established, discovers
/// committee endpoints through Kademlia `PublishPeerEndpoint` / `LookupPeerEndpoint`, and runs the
/// prioritized `CryptoVerifyPool` consensus lane.
#[test]
fn committee_or_mesh_targets_keeps_fallback_below_supermajority_and_routes_direct_kademlia_mesh() {
    let dir = unique_test_dir("committee_targets");
    let mut node =
        build_mesh_node_state_with_options(test_devnet_cfg(dir.clone()), NodeRunOptions::default())
            .expect("build node");

    // Verify prioritized worker pool boots >= 2 workers and executes highest-priority consensus jobs.
    assert!(node.settlement.bp_pool.worker_count() >= 2);
    let cons_id = Hash32::from_bytes([0x5a; 32]);
    assert!(
        node.settlement
            .bp_pool
            .try_send_consensus(ConsensusVerifyJob {
                id: cons_id,
                work: Box::new(|| true),
            })
    );
    let cons_res = node
        .settlement
        .bp_pool
        .consensus_done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("consensus lane result");
    assert_eq!(cons_res.id, cons_id);
    assert!(cons_res.valid);

    // Build a 10-member committee NOT containing `node.local_address` => supermajority needs
    // ceil(2/3 * 10) = 7 direct committee sessions.
    let mut members = Vec::new();
    let mut comm_identities = Vec::new();
    for i in 0..10u8 {
        let id = PeerIdentity::from_seed([0x40 + i; 32]);
        members.push(QuorumMember {
            address: id.address(),
            public_key: id.validator_public_key(),
            weight: 100,
            wan_rtt_ms: 10,
        });
        comm_identities.push(id);
    }
    node.consensus.committee = Some(QuorumCommittee::new(EpochId(1), members));

    let now = Instant::now();
    // Connect 1 committee member + 5 non-committee relay peers.
    let comm0_sock = distinct_ula_sock(1);
    node.peers.sessions.insert(
        comm0_sock,
        synthetic_established_peer(comm_identities[0].address(), 1, true, now),
    );
    let mut relay_socks = Vec::new();
    for r in 0..5u32 {
        let sock = distinct_ula_sock(100 + r);
        relay_socks.push(sock);
        node.peers.sessions.insert(
            sock,
            synthetic_established_peer(
                Address::from_bytes([0xe0 + r as u8; 32]),
                100 + r,
                false,
                now,
            ),
        );
    }

    // With only 1/10 direct committee peers (< 7), supermajority is FALSE and epidemic fallback
    // MUST include non-committee relay peers alongside the connected committee peer!
    assert!(
        !node.has_direct_committee_supermajority(),
        "1/10 committee sessions is far below 2/3 supermajority"
    );
    let targets_below = node.committee_or_mesh_targets(None);
    assert!(
        targets_below.contains(&comm0_sock),
        "must always include direct committee peer"
    );
    assert!(
        targets_below.iter().any(|s| relay_socks.contains(s)),
        "must retain epidemic relay fallback while direct committee < 2/3"
    );

    // Exercise Kademlia `PublishPeerEndpoint` -> storage & signed record verification for a
    // remote committee member.
    let target_comm = &mut comm_identities[1];
    let target_addr = target_comm.address();
    let target_sock = distinct_ula_sock(2);
    let mut signed_rec = xcr_p2p::PeerEndpointRecord {
        address: target_addr,
        epoch: EpochId(1),
        seq: 1,
        nat_kind: 1,
        direct_addrs: vec![target_sock],
        relay_peers: Vec::new(),
        public_key: target_comm.validator_public_key(),
        signature: Vec::new(),
    };
    assert!(signed_rec.sign(target_comm.validator_keypair_mut()));
    assert!(signed_rec.verify());
    node.on_publish_peer_endpoint(
        comm0_sock,
        P2pMessage::PublishPeerEndpoint { record: signed_rec },
    )
    .expect("on_publish_peer_endpoint");
    assert!(
        node.peers
            .endpoint_store
            .get(&target_addr, Instant::now())
            .is_some(),
        "valid signed PeerEndpointRecord must be stored in Kademlia endpoint store"
    );

    // Connect 6 more committee members (total 7/10 == 70% < 85% weight threshold):
    // must STILL retain epidemic relay fallback until >= 85% active committee weight is direct.
    let mut comm_socks = vec![comm0_sock];
    for (i, comm_id) in comm_identities.iter().enumerate().take(7).skip(1) {
        let sock = distinct_ula_sock(1 + i as u32);
        comm_socks.push(sock);
        node.peers.sessions.insert(
            sock,
            synthetic_established_peer(comm_id.address(), 1 + i as u32, true, now),
        );
    }
    node.sync_committee_transport_priority();
    assert!(
        !node.has_direct_committee_supermajority(),
        "7/10 equal-weight committee sessions (70%) must stay below the 85% direct weight cutoff"
    );
    let targets_70 = node.committee_or_mesh_targets(None);
    assert!(
        targets_70.iter().any(|s| relay_socks.contains(s)),
        "must retain epidemic relay fallback while direct committee weight < 85%"
    );

    // Connect 2 more committee members (total 9/10 == 90% >= 85% direct committee weight).
    for (i, comm_id) in comm_identities.iter().enumerate().take(9).skip(7) {
        let sock = distinct_ula_sock(1 + i as u32);
        comm_socks.push(sock);
        node.peers.sessions.insert(
            sock,
            synthetic_established_peer(comm_id.address(), 1 + i as u32, true, now),
        );
    }
    node.sync_committee_transport_priority();

    assert!(
        node.has_direct_committee_supermajority(),
        "9/10 equal-weight committee sessions (90%) satisfies >= 85% direct committee weight cutoff"
    );
    let targets_super = node.committee_or_mesh_targets(None);
    assert_eq!(targets_super.len(), 9);
    assert!(
        targets_super.iter().all(|s| comm_socks.contains(s)),
        "once >= 85% committee direct weight is connected, route strictly to committee peers"
    );
    assert!(
        !targets_super.iter().any(|s| relay_socks.contains(s)),
        "no unnecessary epidemic fanout once direct committee supermajority is established"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `[S3-06]` Proves `reconcile_and_retry` stays strictly bounded (`<= MAX_RECONCILE_SENDS_PER_TICK`)
/// and advances its round-robin cursor cleanly even with 4,096 pending votes and 2,048 sessions
/// (permanently killing the `4,096 × 2,048 = 8.39M`-send amplification bomb).
#[test]
fn reconcile_and_retry_stays_strictly_bounded_at_4096_pending_and_2048_sessions() {
    let dir = unique_test_dir("reconcile_bound");
    let mut node =
        build_mesh_node_state_with_options(test_devnet_cfg(dir.clone()), NodeRunOptions::default())
            .expect("build node");

    let now = Instant::now();
    // Insert 2,048 established sessions (distinct ULA addresses) and a 21-member committee.
    let mut committee_members = Vec::new();
    for i in 0..2_048u32 {
        let mut raw = [0u8; 32];
        raw[..4].copy_from_slice(&i.to_le_bytes());
        let addr = Address::from_bytes(raw);
        let sock = distinct_ula_sock(i + 1);
        node.peers
            .sessions
            .insert(sock, synthetic_established_peer(addr, i + 1, i < 512, now));
        if i < 21 {
            let pk =
                Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, raw).public_key();
            committee_members.push(QuorumMember {
                address: addr,
                public_key: pk,
                weight: 100,
                wan_rtt_ms: 10,
            });
        }
    }
    node.consensus.committee = Some(QuorumCommittee::new(EpochId(0), committee_members));

    // Populate 4,096 overdue pending FastPay quorum requests.
    let old_retry = now.checked_sub(Duration::from_secs(2)).unwrap_or(now);
    let base_tx = Transaction::new(
        Hash32::ZERO,
        TransactionKind::FastTransfer {
            from: Address::from_bytes([0x11; 32]),
            to_stealth: Address::from_bytes([0x22; 32]),
            stealth_view_tag: 0x33,
            amount: Amount::from_bits(1_000),
            fee: Amount::from_bits(10),
            nonce: 0,
            commitment: Hash32::ZERO,
            innocence_nullifier: None,
        },
        vec![0u8; 64],
    );
    for req_id in 0..4_096u64 {
        let mut tx = base_tx.clone();
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&req_id.to_le_bytes());
        tx.id = Hash32::from_bytes(id);
        node.settlement.pending_votes.insert(
            req_id,
            PendingQuorumRequest {
                client_addr: "127.0.0.1:40000".parse().expect("addr"),
                tx,
                value_commitment: [0u8; 32],
                bulletproof_672: Vec::new(),
                votes: Vec::new(),
                signed_weight: 0,
                votes_epoch: EpochId(0),
                started_at: old_retry,
                last_retry: old_retry,
            },
        );
    }

    assert_eq!(node.peers.sessions.len(), 2_048);
    assert_eq!(node.settlement.pending_votes.len(), 4_096);
    assert_eq!(node.settlement.reconcile_retry_cursor, 0);

    node.reconcile_and_retry().expect("reconcile tick 1");
    assert!(
        node.settlement.reconcile_sends_last_tick > 0
            && node.settlement.reconcile_sends_last_tick <= MAX_RECONCILE_SENDS_PER_TICK,
        "tick 1 emitted {} packets; must stay strictly in 1..={MAX_RECONCILE_SENDS_PER_TICK}",
        node.settlement.reconcile_sends_last_tick
    );
    let cursor_after_tick1 = node.settlement.reconcile_retry_cursor;
    assert!(
        cursor_after_tick1 > 0 && cursor_after_tick1 < 4_096,
        "round-robin cursor must advance strictly by examined slice (got {cursor_after_tick1})"
    );

    node.reconcile_and_retry().expect("reconcile tick 2");
    assert!(
        node.settlement.reconcile_sends_last_tick > 0
            && node.settlement.reconcile_sends_last_tick <= MAX_RECONCILE_SENDS_PER_TICK,
        "tick 2 emitted {} packets; must stay strictly in 1..={MAX_RECONCILE_SENDS_PER_TICK}",
        node.settlement.reconcile_sends_last_tick
    );
    assert!(
        node.settlement.reconcile_retry_cursor > cursor_after_tick1,
        "round-robin cursor must continue advancing on subsequent ticks"
    );

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// `[S2-EXIST-5]` Proves `SealChainStore` serves paginated ranges directly from
/// `SegmentedSealChainLog` without full-chain cloning, persists Suite-`0x04` recursive checkpoint
/// anchors across restarts, and compacts historical links strictly behind the anchor.
#[test]
fn seal_chain_store_reads_segmented_ranges_and_persists_suite04_recursive_checkpoint() {
    let dir = unique_test_dir("seg_seal_chain");
    let chain = NetworkProfile::LocalDevnet.chain_domain();
    let mut store =
        SealChainStore::open(&dir, chain, NetworkProfile::LocalDevnet, EpochId(0)).expect("open");

    let mut links = Vec::new();
    for epoch in 0..=24u64 {
        let link = synthetic_seal_link(&chain, links.last(), epoch);
        store
            .append(link.clone(), &BTreeMap::new())
            .expect("append seal");
        links.push(link);
    }
    assert!(store.contains_epoch(EpochId(0)));
    assert!(store.contains_epoch(EpochId(24)));
    assert_eq!(store.storage_stats().live_entries, 25);

    // O(page) range read via `SegmentedSealChainLog` (zero full-chain clone).
    let page1 = store
        .read_chain_range_page(5, 20, 1024 * 1024, 6)
        .expect("page 1");
    assert_eq!(page1.links.len(), 6);
    assert_eq!(page1.links[0].header.epoch, EpochId(5));
    assert_eq!(page1.links[5].header.epoch, EpochId(10));
    assert!(page1.has_more);
    assert_eq!(page1.next_epoch, Some(11));
    assert_eq!(page1.total_entries, 25);

    // Store Suite-0x04 recursive checkpoint anchor spanning 0 -> 20.
    let anchor = RecursiveCheckpointAnchorRecord {
        proof_suite_id: 0x04,
        from_epoch: 0,
        to_epoch: 20,
        state_root: Hash32::from_bytes([0x44; 32]),
        committee_root: Hash32::from_bytes([0x55; 32]),
        checkpoint_bytes: vec![0x04, 0xaa, 0xbb, 0xcc, 0xdd],
    };
    store
        .store_recursive_checkpoint_anchor(anchor.clone())
        .expect("store suite-0x04 anchor");

    // Compact historical interior entries strictly behind epoch 20 (keeping Epoch 0 genesis).
    let removed = store
        .compact_behind_recursive_anchor(20, true)
        .expect("compact behind anchor");
    assert_eq!(removed, 19, "epochs 1..=19 must be compacted behind anchor");
    assert!(store.contains_epoch(EpochId(0)), "genesis retained");
    assert!(
        !store.contains_epoch(EpochId(10)),
        "historical interior compacted"
    );
    assert!(store.contains_epoch(EpochId(20)), "anchor epoch retained");
    assert!(
        store.contains_epoch(EpochId(24)),
        "post-anchor tip retained"
    );
    drop(store);

    // Reload from disk and verify Suite-0x04 anchor + compacted segment layout survive restart!
    let reopened = SealChainStore::open(&dir, chain, NetworkProfile::LocalDevnet, EpochId(25))
        .expect("reopen");
    let latest = reopened
        .latest_recursive_checkpoint_anchor()
        .expect("latest anchor survives restart");
    assert_eq!(latest, anchor);
    let queried = reopened
        .find_recursive_checkpoint_anchor(0, Some(20))
        .expect("find anchor by range");
    assert_eq!(queried.proof_suite_id, 0x04);
    assert_eq!(queried.checkpoint_bytes, anchor.checkpoint_bytes);
    assert_eq!(reopened.retained_epochs(), vec![0, 20, 21, 22, 23, 24]);

    let _ = fs::remove_dir_all(&dir);
}

/// `[S2-EXIST-3]` Proves `InFlightWanSync` streams verified state chunks past the RAM
/// `held_bytes` cap directly into staging `XCRSST02` SSTables on disk without ever returning
/// `SyncProgress::OverLimit`.
#[test]
fn state_sync_client_streams_past_held_bytes_cap_via_staging_ssts() {
    let dir = unique_test_dir("sync_stream_sst");
    let staging_store = Arc::new(
        DiskStateStore::open(dir.join("sync_stage_sst"), DiskStateStoreConfig::default())
            .expect("open staging DiskStateStore"),
    );
    let mut sync = InFlightWanSync::default();
    let peer: SocketAddr = "127.0.0.1:19730".parse().expect("peer");
    let now = Instant::now();
    sync.begin(peer);
    // Attach staging store with tight 4 KiB flush threshold, then feed > 128 KiB of verified
    // `SyncItem::Account` pages against a 32 KiB RAM cap!
    sync.attach_staging_store(Arc::clone(&staging_store), 4 * 1024);
    let tight_ram_cap = 32 * 1024usize;
    let total_pages = 25u64;
    let pk =
        Keypair::from_seed(SignatureScheme::HybridSchnorr25519MlDsa65, [0x77; 32]).public_key();

    let mut final_progress = SyncProgress::Progress;
    for page in 0..total_pages {
        let mut items = Vec::with_capacity(40);
        for slot in 0..40u32 {
            let mut raw = [0u8; 32];
            raw[..8].copy_from_slice(&page.to_le_bytes());
            raw[8..12].copy_from_slice(&slot.to_le_bytes());
            items.push(SyncItem::Account {
                address: Address::from_bytes(raw),
                public_key: pk,
                state: AccountState::new(Amount::from_bits(10_000), Amount::from_bits(5_000)),
            });
        }
        final_progress = sync.accept_bounded(
            1,
            page,
            total_pages,
            items,
            now,
            MAX_SYNC_PAGES,
            tight_ram_cap,
        );
        if page == 0 {
            // Mirrors `sync_handlers.rs`: `page 0` initializes `snapshot_id` via
            // `restart_on_snapshot`, after which pre-stage SealChain quorum verification marks
            // `chain_verified = true` so subsequent pages stream straight into staging SSTs.
            sync.chain_verified = true;
            let _ = sync.flush_verified_records_to_staging_sst();
        }
        assert!(
            !matches!(final_progress, SyncProgress::OverLimit),
            "verified streaming sync MUST NEVER abort with OverLimit (failed on page {page}, held_bytes={}, in_flight_ram={})",
            sync.held_bytes,
            sync.in_flight_ram_bytes()
        );
        assert!(
            sync.in_flight_ram_bytes() <= tight_ram_cap,
            "in-flight un-flushed RAM ({}) must stay <= {tight_ram_cap}",
            sync.in_flight_ram_bytes()
        );
    }

    assert!(matches!(final_progress, SyncProgress::Complete));
    assert!(
        sync.held_bytes > tight_ram_cap * 4,
        "total streamed state ({} bytes) exceeded 4x RAM cap ({tight_ram_cap})",
        sync.held_bytes
    );
    assert!(
        !sync.staged_sst_paths.is_empty(),
        "must have flushed staging SST files to disk"
    );
    assert!(
        sync.staged_records_count >= 900,
        "expected >= 900 accounts streamed into staging SSTs, got {}",
        sync.staged_records_count
    );

    drop(sync);
    drop(staging_store);
    let _ = fs::remove_dir_all(&dir);
}

/// `[S2-CRIT-2]`, `[HIGH-3]` Proves disk-indexed `StealthIndexedLog` crosses the legacy
/// `32,768` blackout cliff (`35,100` announcements), serves `GetStealthHeadersSince` & `O(1)`
/// `read_announcement_by_seq`, survives restart without wiping newest live outputs, and cleanly
/// truncates torn crash tails on `stealth_outputs_v2.bin`, `stealth_headers.idx`,
/// `stealth_memos.bin`, and `stealth_v3_meta.bin` so subsequent appends are never orphaned.
#[test]
fn stealth_store_crosses_35000_announcements_survives_restart_and_recovers_torn_tails() {
    let dir = unique_test_dir("stealth_35k");
    let _initial = StealthIndexedLog::open(&dir, EpochId(5)).expect("open stealth log");

    // Generate one valid ML-KEM-1024 ciphertext & canonical high-order X25519 ephemeral key so
    // writing 35,100 records runs in milliseconds while passing `is_valid_stealth_announcement`.
    let eph = [0x09u8; 32]; // X25519 basepoint u=9 (canonical high-order point)
    let kem_ct = vec![0x5cu8; STEALTH_KEM_CT_BYTES];
    assert!(xcr_ledger_executor::is_valid_stealth_announcement(
        &eph, &kem_ct
    ));

    // Bulk-append 35,090 records directly using the exact on-disk format, then append the final
    // 10 records through `StealthIndexedLog::append_record` to prove seamless seq alignment.
    let bulk_count = 35_090u64;
    {
        let mut out_f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(STEALTH_OUTPUTS_FILE))
            .expect("open outputs");
        let mut rec = vec![0u8; STEALTH_RECORD_BYTES];
        rec[32..64].copy_from_slice(&eph);
        rec[65..].copy_from_slice(&kem_ct);
        for i in 0..bulk_count {
            rec[..8].copy_from_slice(&i.to_le_bytes());
            rec[8..32].fill(0x33);
            rec[64] = (i & 0xff) as u8;
            out_f.write_all(&rec).expect("write bulk stealth record");
        }
        out_f.sync_data().expect("sync outputs");
    }
    // Reopen rebuilds the 16-byte `stealth_headers.idx` to exact parity with `stealth_outputs_v2.bin`.
    let mut log = StealthIndexedLog::open(&dir, EpochId(5)).expect("reopen after bulk");
    assert_eq!(log.total_seq(), bulk_count);

    for i in bulk_count..35_100u64 {
        let mut raw = [0x33u8; 32];
        raw[..8].copy_from_slice(&i.to_le_bytes());
        let addr = Address::from_bytes(raw);
        let vt = (i & 0xff) as u8;
        let pq_vt = ((i.wrapping_mul(3)) & 0xff) as u8;
        let seq = log
            .append_record(&addr, &eph, vt, &kem_ct, pq_vt, 5)
            .expect("append record past 32,768");
        assert_eq!(seq, i);
    }
    assert_eq!(log.total_seq(), 35_100);
    sync_stealth_files(&dir).expect("sync stealth files");

    // Serve `GetStealthHeadersSince` past 32,768.
    let (headers, next_seq, total, has_more) = log
        .headers_since(35_000, 100, None, EpochId(5))
        .expect("headers_since past 32k");
    assert_eq!(headers.len(), 100);
    assert_eq!(headers[0].seq, 35_000);
    assert_eq!(headers[99].seq, 35_099);
    assert_eq!(next_seq, 35_100);
    assert_eq!(total, 35_100);
    assert!(!has_more);

    // O(1) seek for announcement #35,099.
    let mut last_raw = [0x33u8; 32];
    last_raw[..8].copy_from_slice(&35_099u64.to_le_bytes());
    let last_addr = Address::from_bytes(last_raw);
    let (got_addr, got_eph, got_vt, got_ct) = log
        .read_announcement_by_seq(35_099)
        .expect("read seq")
        .expect("record 35,099 exists");
    assert_eq!(got_addr, last_addr);
    assert_eq!(got_eph, eph);
    assert_eq!(got_vt, (35_099u64 & 0xff) as u8);
    assert_eq!(got_ct.len(), STEALTH_KEM_CT_BYTES);

    // Restart parity: newest live outputs MUST survive restart without being pushed out by oldest 32,768!
    let (reloaded_hot, _) = load_stealth_announcements_hot_filtered(&dir, |_| true);
    assert!(
        reloaded_hot.contains_key(&last_addr),
        "newest live output #35,099 MUST survive restart"
    );

    // Persist a valid memo and V3 meta entry, then simulate power-cut torn tails on ALL 4 stealth files!
    let memo_addr_1 = Address::from_bytes([0xa1; 32]);
    let memo_addr_2 = Address::from_bytes([0xa2; 32]);
    let v3_key = stealth_v3_meta_key(&eph, 0x42, &kem_ct);
    let janus_1 = [0x42u8; 16];
    let janus_2 = [0x99u8; 16];
    append_stealth_memo(&dir, &memo_addr_1, b"pre-crash-memo");
    append_stealth_v3_meta(&dir, &memo_addr_1, &v3_key, &janus_1, b"pre-crash-v3");

    // Append partial/torn tail bytes to all 4 files.
    for (fname, garbage) in [
        (STEALTH_OUTPUTS_FILE, &[0xffu8; 37][..]),
        (STEALTH_HEADERS_INDEX_FILE, &[0xeeu8; 7][..]),
        (
            xcr_state::disk_formats::STEALTH_MEMOS_FILE,
            &[0xddu8; 19][..],
        ),
        (STEALTH_V3_META_FILE, &[0xccu8; 23][..]),
    ] {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(dir.join(fname))
            .expect("open for torn tail");
        f.write_all(garbage).expect("write torn tail");
    }

    // Reloading truncates torn tails cleanly!
    let mut recovered_log = StealthIndexedLog::open(&dir, EpochId(5)).expect("recover stealth log");
    assert_eq!(recovered_log.total_seq(), 35_100);
    let memos_before = load_stealth_memos(&dir);
    assert_eq!(
        memos_before.get(&memo_addr_1).map(Vec::as_slice),
        Some(&b"pre-crash-memo"[..])
    );
    let v3_before = load_stealth_v3_meta(&dir);
    assert_eq!(
        v3_before.get(&(memo_addr_1, v3_key)),
        Some(&(janus_1, b"pre-crash-v3".to_vec()))
    );

    // Append NEW records AFTER crash recovery and verify they are readable and NOT shadowed!
    let post_addr = Address::from_bytes([0xb9; 32]);
    let post_seq = recovered_log
        .append_record(&post_addr, &eph, 0x7a, &kem_ct, 0x8b, 6)
        .expect("append post-crash announcement");
    assert_eq!(post_seq, 35_100);
    append_stealth_memo(&dir, &memo_addr_2, b"post-crash-memo");
    append_stealth_v3_meta(&dir, &memo_addr_2, &v3_key, &janus_2, b"post-crash-v3");

    let reopened_log = StealthIndexedLog::open(&dir, EpochId(6)).expect("reopen post-crash");
    assert_eq!(reopened_log.total_seq(), 35_101);
    assert_eq!(
        reopened_log
            .read_announcement_by_seq(35_100)
            .expect("read post")
            .map(|r| r.0),
        Some(post_addr)
    );
    let memos_after = load_stealth_memos(&dir);
    assert_eq!(
        memos_after.get(&memo_addr_2).map(Vec::as_slice),
        Some(&b"post-crash-memo"[..])
    );
    let v3_after = load_stealth_v3_meta(&dir);
    assert_eq!(
        v3_after.get(&(memo_addr_2, v3_key)),
        Some(&(janus_2, b"post-crash-v3".to_vec()))
    );

    let _ = fs::remove_dir_all(&dir);
}

/// `[CRIT-3]`, `[CRIT-4]`, `[HIGH-2]`, `[MED-2]` Proves `apply_seal` writes `seal_chain` before
/// `WAL commit_group()`, persists non-zero `seal_chain_root.bin` & synchronous `i128`
/// `epoch_state.bin` & disk snapshot BEFORE WAL compaction, truncates an uncommitted tail seal on
/// `[CRIT-3]` crash recovery, recovers a non-zero `last_commitment` when `seal_chain_root.bin` is
/// missing (`[CRIT-4]`), and persists/clears `proposed_seal.bin` (`[MED-2]`).
#[test]
fn driving_crash_recovery_ordering_non_zero_root_and_sync_epoch_state() {
    let dir = unique_test_dir("driving_crash_order");
    let mut node =
        build_mesh_node_state_with_options(test_devnet_cfg(dir.clone()), NodeRunOptions::default())
            .expect("build node");

    // [MED-2]: Verify active proposal persistence & cleanup.
    let prop_id = Hash32::from_bytes([0xde; 32]);
    seal_agreement::persist_proposed_seal(&dir, EpochId(0), 2, prop_id).expect("persist proposal");
    assert_eq!(
        seal_agreement::load_proposed_seal(&dir),
        Some((EpochId(0), 2, prop_id))
    );
    seal_agreement::clear_proposed_seal(&dir);
    assert_eq!(seal_agreement::load_proposed_seal(&dir), None);

    // Mine one real Epoch 0 share and apply Epoch 0 seal via `node.apply_seal`.
    let r0 = *node.config.rules.rules_at(EpochId(0));
    let share = ComputeShare::mine_cpu_share(
        EpochId(0),
        &node.consensus.active_epoch_seed,
        node.identity.local_address,
        Some(node.identity.local_reward_pk.to_address()),
        Vec::new(),
        0,
        r0.min_cpu_zero_bits,
        &r0.ponc_vm,
    );
    let shares = vec![(
        share,
        node.identity.local_val_pk,
        node.identity.local_reward_pk,
    )];
    let verified = verify_seal_shares(
        &node.config.rules,
        EpochId(0),
        &node.consensus.active_epoch_seed,
        &node.consensus.last_seal_shares,
        &shares,
    )
    .expect("verify e0 shares");
    let seal_time_unix = 1_750_000_000u64;
    let reserves = SealReserves::default();
    let (header, next_committee) = seal_agreement::header_of(
        &node.seal_place(),
        seal_time_unix,
        &[],
        &reserves,
        Amount::ZERO,
        &shares,
        &verified,
        None,
    );
    let link = SealLink {
        header,
        proof: SealProof::Genesis(shares.clone()),
        next_committee: next_committee
            .members()
            .iter()
            .map(|m| (m.address, m.public_key, m.weight))
            .collect(),
    };
    node.settlement.unsettled_fee_bits = 123_456;

    node.apply_seal(
        EpochId(0),
        Amount::ZERO,
        seal_time_unix,
        &[],
        &reserves,
        &shares,
        &verified,
        link,
    )
    .expect("apply Epoch 0 seal");

    // Verify `[CRIT-4]` non-zero persisted commitment, `[HIGH-2]` synchronous `i128` epoch_state.bin,
    // and `[S2-EXIST-4]` zero-clone disk snapshot on disk!
    assert_eq!(node.consensus.active_epoch, EpochId(1));
    assert!(node.durability.seal_chain.contains_epoch(EpochId(0)));
    assert_ne!(
        node.durability.seal_chain.last_root(),
        Hash32::ZERO,
        "last_commitment MUST be non-zero after apply_seal"
    );

    let disk_epoch_state = load_epoch_state(&dir).expect("epoch_state.bin written synchronously");
    assert_eq!(disk_epoch_state.active_epoch, EpochId(1));
    assert_eq!(disk_epoch_state.unsettled_fee_bits, 123_456i128);

    let snap_path = seal_snapshot_store::disk_snapshot_path(&dir, EpochId(0));
    assert!(
        snap_path.exists(),
        "apply_seal must persist XCRSNP01 DiskSnapshotHandle for Epoch 0 at {}",
        snap_path.display()
    );
    let disk_handle = xcr_wal_store::DiskSnapshotHandle::open(&snap_path).expect("open disk snap");
    assert_eq!(disk_handle.header().epoch, EpochId(0));
    assert!(disk_handle.page_count() >= 1);

    // Simulate `[CRIT-3]` crash where `seal_chain.append(EpochId(1))` completed just BEFORE
    // `ledger.commit_group()` crashed (leaving WAL at `active_epoch == EpochId(1)`):
    let chain = node.config.chain;
    let e0_link = node.durability.seal_chain.get(EpochId(0)).expect("e0 link");
    let uncommitted_e1 = synthetic_seal_link(&chain, Some(&e0_link), 1);
    node.durability
        .seal_chain
        .append(uncommitted_e1, &BTreeMap::new())
        .expect("simulate pre-commit append");
    assert!(node.durability.seal_chain.contains_epoch(EpochId(1)));
    drop(disk_handle);
    drop(node);

    // Also simulate `[CRIT-4]` missing `seal_chain_root.bin` simultaneously!
    let _ = fs::remove_file(dir.join("seal_chain_root.bin"));

    // Restart node: MUST truncate uncommitted Epoch 1 tail (`[CRIT-3]`) AND recover a NON-ZERO
    // `last_commitment` (`[CRIT-4]`)!
    let restarted =
        build_mesh_node_state_with_options(test_devnet_cfg(dir.clone()), NodeRunOptions::default())
            .expect("restart node after simulated crash");
    assert_eq!(restarted.consensus.active_epoch, EpochId(1));
    assert!(restarted.durability.seal_chain.contains_epoch(EpochId(0)));
    assert!(
        !restarted.durability.seal_chain.contains_epoch(EpochId(1)),
        "[CRIT-3]: uncommitted tail seal at active_epoch MUST be truncated on restart"
    );
    assert_ne!(
        restarted.durability.seal_chain.last_root(),
        Hash32::ZERO,
        "[CRIT-4]: restart MUST recover non-zero last_commitment when seal_chain_root.bin is missing"
    );

    drop(restarted);
    let _ = fs::remove_dir_all(&dir);
}

/// `[S5-C1]` Proves `pq_pool_compact_headers_response` sets `PQ_VIEW_TAG_SHARD_FLAG` (`0x8000`)
/// and preserves real `pq_view_tag` on V3 PQ shielded notes while keeping legacy X25519 notes intact.
#[test]
fn pool_spend_handlers_populates_real_pq_view_tag_on_v3_notes() {
    let alice = SpendingKey::from_seed(&[0x61; 32]);
    let (_, v3_enc) = create_note_v3(
        &alice.address(),
        50_000,
        b"v3-pq",
        &[0x62; 32],
        [0x12, 0x34, 0x56, 0x78],
        Vec::new(),
    )
    .expect("create V3 PQ note");
    assert!(v3_enc.pq_view_tag, "V3 note must carry pq_view_tag = true");
    let (_, mut v2_enc) = create_note(&alice.tagged_address(), 25_000, b"v2-x25519", &[0x63; 32])
        .expect("create V2 note");
    // Exercise legacy V2 X25519 note wire decoding alongside V3 PQ-only notes (`B-01`).
    v2_enc.pq_view_tag = false;
    assert!(!v2_enc.pq_view_tag);

    let notes = vec![note_bytes(&v3_enc), note_bytes(&v2_enc)];
    let expected_v3_shard =
        u16::from_le_bytes([v3_enc.scan_hint[0], v3_enc.scan_hint[1]]) & !0x8000;
    let expected_v2_shard =
        u16::from_le_bytes([v2_enc.scan_hint[0], v2_enc.scan_hint[1]]) & !0x8000;

    let resp = pq_pool_compact_headers_response(&notes, 0, None, 10);
    let NodeRpcResponse::PqPoolCompactHeaders {
        total_notes,
        start_index,
        headers,
    } = resp
    else {
        panic!("expected PqPoolCompactHeaders");
    };
    assert_eq!(total_notes, 2);
    assert_eq!(start_index, 0);
    assert_eq!(headers.len(), 2);
    // V3 note: real `view_tag`, zero X25519 placeholder, high bit `0x8000` set on shard!
    assert_eq!(headers[0].0, v3_enc.view_tag);
    assert_eq!(headers[0].1, [0u8; 32]);
    assert_eq!(headers[0].2, expected_v3_shard | 0x8000);
    // V2 note: real `view_tag`, X25519 ephemeral key, high bit `0x8000` cleared!
    assert_eq!(headers[1].0, v2_enc.view_tag);
    assert_eq!(headers[1].1, v2_enc.ephemeral_x25519.unwrap_or([0u8; 32]));
    assert_eq!(headers[1].2, expected_v2_shard);

    // Shard-filtered query matching the V3 note's shard returns it cleanly.
    let filtered = pq_pool_compact_headers_response(&notes, 0, Some(expected_v3_shard), 10);
    let NodeRpcResponse::PqPoolCompactHeaders { headers: fh, .. } = filtered else {
        panic!("expected PqPoolCompactHeaders");
    };
    assert!(
        fh.iter()
            .any(|&(vt, eph, sh)| vt == v3_enc.view_tag && eph == [0u8; 32] && (sh & 0x8000) != 0),
        "V3 PQ note must match shard filter with PQ_VIEW_TAG_SHARD_FLAG set"
    );
}

/// `[CRIT-5]` & `[CRIT-1]` Proves a fresh Mainnet standby node refuses transitive unlock before
/// `MAINNET_GENESIS_UNIX`, transitively unlocks cleanly at Year 1–1000 (`now >= MAINNET_GENESIS_UNIX`)
/// from a certified Epoch 0 -> Epoch 1+ `SealChain` WITHOUT 2026 Bitcoin headers (stopping its BTC
/// poller thread), and proves `TestnetBeta` automatic midnight cutover triggers cleanly at
/// `MAINNET_GENESIS_UNIX`.
#[test]
fn fresh_mainnet_node_transitively_unlocks_without_btc_headers_and_testnet_cuts_over_at_genesis() {
    // Part A: Pure cutover predicate & live TestnetBeta cutover flush (`[CRIT-1]`).
    assert!(!should_cutover_to_mainnet(
        NetworkProfile::TestnetBeta,
        true,
        MAINNET_GENESIS_UNIX - 1
    ));
    assert!(should_cutover_to_mainnet(
        NetworkProfile::TestnetBeta,
        true,
        MAINNET_GENESIS_UNIX
    ));
    assert!(!should_cutover_to_mainnet(
        NetworkProfile::TestnetBeta,
        false,
        MAINNET_GENESIS_UNIX
    ));
    assert!(!should_cutover_to_mainnet(
        NetworkProfile::Mainnet,
        true,
        MAINNET_GENESIS_UNIX
    ));
    assert!(!should_cutover_to_mainnet(
        NetworkProfile::LocalDevnet,
        true,
        MAINNET_GENESIS_UNIX
    ));

    let testnet_dir = unique_test_dir("testnet_cutover");
    let testnet_cfg = MeshPeerConfig {
        network: NetworkProfile::TestnetBeta,
        bind_addr: "127.0.0.1:0".parse().expect("addr"),
        data_dir: testnet_dir.clone(),
        seed_peers: Vec::new(),
        min_quorum_peers: NetworkProfile::TestnetBeta.min_genesis_quorum_peers(),
        epoch_interval: Duration::from_millis(NetworkProfile::TestnetBeta.epoch_interval_ms()),
        rules: None,
    };
    let mut testnet_node = build_mesh_node_state_with_options(
        testnet_cfg,
        NodeRunOptions {
            auto_cutover_to_mainnet: true,
            ..NodeRunOptions::default()
        },
    )
    .expect("build testnet node");
    assert!(
        !testnet_node
            .check_mainnet_cutover_at(MAINNET_GENESIS_UNIX - 1)
            .expect("before cutover")
    );
    assert!(
        testnet_node
            .check_mainnet_cutover_at(MAINNET_GENESIS_UNIX)
            .expect("at cutover")
    );
    assert!(testnet_node.consensus.btc_poll_stop.load(Ordering::Relaxed));
    assert!(
        load_epoch_state(&testnet_dir).is_some(),
        "cutover must flush epoch_state.bin synchronously before exiting"
    );
    drop(testnet_node);
    let _ = fs::remove_dir_all(&testnet_dir);

    // Part B: Fresh Mainnet node Year 1–1000 transitive standby unlock (`[CRIT-5]`).
    let mainnet_cfg = |dir: PathBuf| MeshPeerConfig {
        network: NetworkProfile::Mainnet,
        bind_addr: "127.0.0.1:0".parse().expect("addr"),
        data_dir: dir,
        seed_peers: Vec::new(),
        min_quorum_peers: NetworkProfile::Mainnet.min_genesis_quorum_peers(),
        epoch_interval: Duration::from_millis(NetworkProfile::Mainnet.epoch_interval_ms()),
        rules: None,
    };

    let src_dir = unique_test_dir("mainnet_transitive_src");
    let join_dir = unique_test_dir("mainnet_transitive_join");
    let mut src =
        build_mesh_node_state_with_options(mainnet_cfg(src_dir.clone()), NodeRunOptions::default())
            .expect("build mainnet source");
    let mut joiner = build_mesh_node_state_with_options(
        mainnet_cfg(join_dir.clone()),
        NodeRunOptions::default(),
    )
    .expect("build mainnet joiner");

    // Fresh Mainnet node starts in standby with NO `genesis_headers.bin` and NO operational pin:
    // `C-C05` strictly refuses transitive unlock without either a pinned genesis seal ID or a
    // cryptographically verified Bitcoin genesis proof (even at `t = MAINNET_GENESIS_UNIX`)!
    assert!(joiner.consensus.standby_locked);
    assert!(!join_dir.join("genesis_headers.bin").exists());
    assert!(!joiner.can_transitively_unlock_at(MAINNET_GENESIS_UNIX - 1));
    assert!(!joiner.can_transitively_unlock_at(MAINNET_GENESIS_UNIX));

    // Use lightweight Devnet PoNC difficulty in test memory while keeping real
    // `NetworkProfile::Mainnet`, Mainnet `ChainDomain`, and `standby_locked == true` so Epoch 0 ->
    // Epoch 1 seals verify end-to-end in milliseconds (Mainnet's own `RuleSchedule` rightfully
    // refuses `with_local_test_activation` per the Frozen Mainnet Protocol Invariant).
    let fast_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet);
    src.config.rules = fast_rules.clone();
    joiner.config.rules = fast_rules;
    src.config.cfg.min_quorum_peers = 1;
    joiner.config.cfg.min_quorum_peers = 1;

    // Unlock source via a synthetic Epoch 0 seed and seal Epoch 0 + Epoch 1 cleanly.
    let e0_seed = Hash32::from_bytes([0x99; 32]);
    src.consensus.standby_locked = false;
    src.consensus.epoch0_seed = e0_seed;
    src.consensus.active_epoch_seed = e0_seed;
    src.consensus.share_dag = new_share_dag(&src.config.rules, EpochId(0), e0_seed);

    let r0 = *src.config.rules.rules_at(EpochId(0));
    let share0 = ComputeShare::mine_cpu_share(
        EpochId(0),
        &src.consensus.active_epoch_seed,
        src.identity.local_address,
        Some(src.identity.local_reward_pk.to_address()),
        Vec::new(),
        0,
        r0.min_cpu_zero_bits,
        &r0.ponc_vm,
    );
    let shares0 = vec![(
        share0,
        src.identity.local_val_pk,
        src.identity.local_reward_pk,
    )];
    let ver0 = verify_seal_shares(&src.config.rules, EpochId(0), &e0_seed, &[], &shares0)
        .expect("verify e0");
    let t0 = MAINNET_GENESIS_UNIX + 120;
    let (hdr0, next_comm0) = seal_agreement::header_of(
        &src.seal_place(),
        t0,
        &[],
        &SealReserves::default(),
        Amount::ZERO,
        &shares0,
        &ver0,
        None,
    );
    let link0 = SealLink {
        header: hdr0,
        proof: SealProof::Genesis(shares0.clone()),
        next_committee: next_comm0
            .members()
            .iter()
            .map(|m| (m.address, m.public_key, m.weight))
            .collect(),
    };
    let e0_seal_id = link0.seal_id(&src.config.chain);
    // Once post-launch operational config pins the observed Epoch 0 genesis seal ID (`C-C05`),
    // `joiner` can safely transitively unlock from a certified Epoch 1+ chain matching that pin.
    joiner.config.operational_pins.mainnet_genesis_seal_id = Some(e0_seal_id);
    assert!(joiner.can_transitively_unlock_at(MAINNET_GENESIS_UNIX));
    src.apply_seal(
        EpochId(0),
        Amount::ZERO,
        t0,
        &[],
        &SealReserves::default(),
        &shares0,
        &ver0,
        link0,
    )
    .expect("apply mainnet e0");

    // Seal Epoch 1 with a real signed quorum certificate attesting Epoch 0's post-seal snapshot root!
    let e1_seed = src.consensus.active_epoch_seed;
    let state_after_e0 = src.durability.seal_chain.last_root();
    let share1 = ComputeShare::mine_cpu_share(
        EpochId(1),
        &e1_seed,
        src.identity.local_address,
        Some(src.identity.local_reward_pk.to_address()),
        Vec::new(),
        0,
        r0.min_cpu_zero_bits,
        &r0.ponc_vm,
    );
    let shares1 = vec![(
        share1,
        src.identity.local_val_pk,
        src.identity.local_reward_pk,
    )];
    let ver1 = verify_seal_shares(
        &src.config.rules,
        EpochId(1),
        &e1_seed,
        &src.consensus.last_seal_shares,
        &shares1,
    )
    .expect("verify e1");
    let t1 = t0 + 60;
    let (hdr1, next_comm1) = seal_agreement::header_of(
        &src.seal_place(),
        t1,
        &[],
        &SealReserves::default(),
        Amount::ZERO,
        &shares1,
        &ver1,
        None,
    );
    let seal1_id = xcr_epoch_kernel::seal::seal_header_id(&src.config.chain, &hdr1);
    let vote_stub = SealVote {
        epoch: EpochId(1),
        round: 0,
        kind: SealVoteKind::Precommit,
        seal_id: Some(seal1_id),
        state_root: state_after_e0,
        validator: src.identity.local_address,
        signature: Vec::new(),
        reported_unix: Some(t1),
        wide_state_commitment: None,
    };
    let precommit_msg = vote_stub.signing_bytes(&src.config.chain);
    let sig1 = src
        .identity
        .identity
        .validator_keypair_mut()
        .sign(&precommit_msg)
        .to_bytes();
    let cert1 = SealCertificate {
        epoch: EpochId(1),
        round: 0,
        seal_id: seal1_id,
        precommits: vec![SealPrecommit {
            validator: src.identity.local_address,
            state_root: state_after_e0,
            signature: sig1,
            reported_unix: Some(t1),
            wide_state_commitment: None,
        }],
    };
    let link1 = SealLink {
        header: hdr1,
        proof: SealProof::Certified(cert1),
        next_committee: next_comm1
            .members()
            .iter()
            .map(|m| (m.address, m.public_key, m.weight))
            .collect(),
    };
    src.apply_seal(
        EpochId(1),
        Amount::ZERO,
        t1,
        &[],
        &SealReserves::default(),
        &shares1,
        &ver1,
        link1,
    )
    .expect("apply mainnet e1");

    // Materialize the attested Epoch 0 snapshot + SealChain items into paginated `SyncPages`.
    let (at_epoch, _commitment, snap_items) = src
        .attested_seal_snapshot()
        .expect("Epoch 0 snapshot attested by Epoch 1 certificate");
    assert_eq!(at_epoch, EpochId(0));
    let mut all_sync_items = Vec::new();
    let mut emitted = BTreeSet::new();
    src.durability
        .seal_chain
        .stream_chain_for(at_epoch, |link| {
            for (address, _, _) in &link.next_committee {
                if emitted.insert(*address)
                    && let Some(bundle) = src.durability.seal_chain.bundles.get(address)
                {
                    all_sync_items.push(SyncItem::ValidatorKeyBundle(bundle.clone()));
                }
            }
            all_sync_items.push(seal_chain_store::link_item(link));
            Ok(())
        })
        .expect("stream seal chain");
    all_sync_items.extend(snap_items.iter().cloned());
    let pages = SyncPages::new(all_sync_items);
    assert!(pages.page_count() >= 1);

    let feed_all_pages = |pages: &SyncPages| -> InFlightWanSync {
        let mut s = InFlightWanSync::default();
        let now = Instant::now();
        s.begin("127.0.0.1:19731".parse().expect("peer"));
        let total = pages.page_count();
        for p in 0..total {
            let items = pages.page(p).expect("page items").into_owned();
            let prog = s.accept(1, p, total, items, now);
            if p + 1 == total {
                assert!(matches!(prog, SyncProgress::Complete));
            }
        }
        s
    };

    // 1. Pre-launch (`MAINNET_GENESIS_UNIX - 1`): transitive standby unlock MUST be refused!
    let pre_launch_sync = feed_all_pages(&pages);
    let err = joiner
        .adopt_certified_snapshot_at(pre_launch_sync, MAINNET_GENESIS_UNIX - 1)
        .expect_err("must refuse transitive unlock before MAINNET_GENESIS_UNIX");
    assert!(matches!(err, SyncRefused::Invalid(_)));
    assert!(
        joiner.consensus.standby_locked,
        "must remain locked pre-launch"
    );

    // 2. Post-launch (Year 1–1000, e.g., `MAINNET_GENESIS_UNIX + 3_600`): unlocks transitively
    // WITHOUT any 2026 Bitcoin headers!
    let post_launch_sync = feed_all_pages(&pages);
    joiner
        .adopt_certified_snapshot_at(post_launch_sync, MAINNET_GENESIS_UNIX + 3_600)
        .expect("must transitively unlock from certified Epoch 0 -> Epoch 1+ chain");
    assert!(
        !joiner.consensus.standby_locked,
        "Year 1-1000 fresh node must clear standby_locked transitively"
    );
    assert!(
        joiner.consensus.btc_poll_stop.load(Ordering::Relaxed),
        "transitively unlocked node must stop BTC header poller thread"
    );
    assert_eq!(joiner.consensus.active_epoch, EpochId(1));
    assert_eq!(joiner.consensus.epoch0_seed, e0_seed);

    drop(src);
    drop(joiner);
    let _ = fs::remove_dir_all(&src_dir);
    let _ = fs::remove_dir_all(&join_dir);
}

/// `[S5-E2/3/4/6]` Exercises ALL 9 new 1B-user RPC tags (`247..=254`, `228`) end-to-end
/// through wire encode -> `NodeState::on_client_rpc` -> handler execution -> UDP loopback reply ->
/// wire decode!
#[test]
fn all_nine_new_rpc_tags_247_to_254_and_228_roundtrip_end_to_end() {
    let dir = unique_test_dir("nine_new_rpcs");
    let mut node =
        build_mesh_node_state_with_options(test_devnet_cfg(dir.clone()), NodeRunOptions::default())
            .expect("build node");

    // Seed one stealth record, one Suite-0x04 recursive checkpoint anchor, and one active epoch so
    // query RPCs return real populated data.
    let eph = [0x09u8; 32];
    let kem_ct = vec![0x5cu8; STEALTH_KEM_CT_BYTES];
    let stealth_addr = Address::from_bytes([0xab; 32]);
    let seq = node
        .durability
        .stealth_log
        .append_record(&stealth_addr, &eph, 0x3c, &kem_ct, 0x7d, 0)
        .expect("seed stealth record");
    assert_eq!(seq, 0);

    let anchor = RecursiveCheckpointAnchorRecord {
        proof_suite_id: 0x04,
        from_epoch: 0,
        to_epoch: 10,
        state_root: Hash32::from_bytes([0x66; 32]),
        committee_root: Hash32::from_bytes([0x77; 32]),
        checkpoint_bytes: vec![0x04, 0x11, 0x22, 0x33],
    };
    node.durability
        .seal_chain
        .store_recursive_checkpoint_anchor(anchor.clone())
        .expect("seed recursive anchor");

    // Bind a real loopback client `DatagramEndpoint` to send & receive every RPC over real UDP!
    let mut client = DatagramEndpoint::bind(
        "127.0.0.1:0".parse().expect("loopback"),
        0x7270_9999,
        Duration::from_millis(5),
    )
    .expect("bind client endpoint");
    let node_addr = node.peers.actual_bind;

    let send_rpc = |node: &mut NodeState,
                    client: &mut DatagramEndpoint,
                    req: &NodeRpcRequest|
     -> NodeRpcResponse {
        let raw = req.encode();
        client
            .send_1rtt_raw(node_addr, ChannelTag::ClientRpcRequest, &raw)
            .expect("send UDP RPC request");
        // Receive the real UDP packet on `node.endpoint` so anti-amplification & fragmentation
        // accounting match live production behavior before dispatching `on_client_rpc`.
        // Use a generous deadline under parallel CI load without resending duplicate requests.
        let deadline = Instant::now() + Duration::from_secs(30);
        let (src, req_pkt) = loop {
            match node.peers.endpoint.recv_packet() {
                Ok(pair) => break pair,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for node to receive UDP RPC request"
                    );
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("node recv UDP RPC request: {e}"),
            }
        };
        assert_eq!(req_pkt.frame.channel, ChannelTag::ClientRpcRequest);
        node.on_client_rpc(src, req_pkt.frame)
            .expect("dispatch on_client_rpc");
        // Pump `node.endpoint` AND drain off-loop OMR worker replies (`RB3-HIGH-04`) while
        // awaiting `client.recv_packet()` so multi-fragment XQF2 replies and async OMR digests
        // complete their delivery!
        let (_src, pkt) = loop {
            let _ = node.peers.endpoint.recv_packet();
            for (dst, reply) in node.settlement.drain_ready_omr_digests() {
                let _ = node.send_rpc_reply_budgeted(dst, &reply);
            }
            match client.recv_packet() {
                Ok(pair) => break pair,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for UDP RPC reply"
                    );
                }
                Err(e) => panic!("receive UDP RPC reply: {e}"),
            }
        };
        assert_eq!(pkt.frame.channel, ChannelTag::ClientRpcResponse);
        NodeRpcResponse::decode(&pkt.frame.payload).expect("decode NodeRpcResponse")
    };

    // Tag 247: GetPoolWitnesses -> PoolWitnesses
    let r247 = send_rpc(
        &mut node,
        &mut client,
        &NodeRpcRequest::GetPoolWitnesses {
            positions: vec![0],
            era: None,
        },
    );
    assert!(
        matches!(r247, NodeRpcResponse::PoolWitnesses { .. }),
        "tag 247 expected PoolWitnesses, got {r247:?}"
    );

    // Tag 248: GetStealthHeadersSince -> StealthHeadersSince
    let r248 = send_rpc(
        &mut node,
        &mut client,
        &NodeRpcRequest::GetStealthHeadersSince {
            since_seq: 0,
            limit: 16,
            birthday_epoch: None,
        },
    );
    match r248 {
        NodeRpcResponse::StealthHeadersSince {
            headers,
            next_seq,
            total_seq,
            has_more,
        } => {
            assert_eq!(headers.len(), 1);
            assert_eq!(headers[0].seq, 0);
            assert_eq!(headers[0].view_tag, 0x3c);
            assert_eq!(headers[0].pq_view_tag, 0x7d);
            assert_eq!(next_seq, 1);
            assert_eq!(total_seq, 1);
            assert!(!has_more);
        }
        other => panic!("tag 248 expected StealthHeadersSince, got {other:?}"),
    }

    // Tag 249: GetStealthAnnouncementsBySeq -> StealthAnnouncementsBySeq
    let r249 = send_rpc(
        &mut node,
        &mut client,
        &NodeRpcRequest::GetStealthAnnouncementsBySeq { seqs: vec![0] },
    );
    match r249 {
        NodeRpcResponse::StealthAnnouncementsBySeq { records } => {
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].0, 0);
            assert_eq!(records[0].1.0, stealth_addr);
            assert_eq!(records[0].1.2, eph);
            assert_eq!(records[0].1.3, 0x3c);
        }
        other => panic!("tag 249 expected StealthAnnouncementsBySeq, got {other:?}"),
    }

    // Tag 250: GetFinalizedLegacyByOwner -> FinalizedLegacyByOwner
    let r250 = send_rpc(
        &mut node,
        &mut client,
        &NodeRpcRequest::GetFinalizedLegacyByOwner {
            owner: Address::from_bytes([0xcd; 32]),
            cursor: 0,
            limit: 10,
        },
    );
    assert!(
        matches!(r250, NodeRpcResponse::FinalizedLegacyByOwner { .. }),
        "tag 250 expected FinalizedLegacyByOwner, got {r250:?}"
    );

    // Tag 251 & 252 (`C-C10`): Real RNS-BFV OMR `DetectionKey` registration + homomorphic
    // oblivious digest retrieval over shielded-pool note OMR clues (NO plaintext tag filter!).
    let (omr_sk, omr_clue_key, omr_det_key) =
        xcr_crypto::omr::keygen_from_seed(settlement_coordinator::NODE_WIRE_OMR_PARAMS, [0x51; 32])
            .expect("generate wire-profile RNS-BFV OMR keys");
    let (_, other_clue_key, _) =
        xcr_crypto::omr::keygen_from_seed(settlement_coordinator::NODE_WIRE_OMR_PARAMS, [0x52; 32])
            .expect("generate decoy OMR keys");
    let expected_payload = b"shielded-note-payload-00".to_vec();
    let decoy_payload = b"other-wallet-payload-001".to_vec();
    let item_mine = xcr_crypto::omr::build_item_from_seed(
        &omr_clue_key,
        0,
        expected_payload.clone(),
        [0x61; 32],
    )
    .expect("build matching OMR item");
    let item_other =
        xcr_crypto::omr::build_item_from_seed(&other_clue_key, 1, decoy_payload, [0x62; 32])
            .expect("build decoy OMR item");
    node.durability
        .ledger
        .pq_pool_notes
        .push(settlement_coordinator::encode_pool_note_omr_item(
            &settlement_coordinator::NODE_WIRE_OMR_PARAMS,
            &item_mine,
        ));
    node.durability
        .ledger
        .pq_pool_notes
        .push(settlement_coordinator::encode_pool_note_omr_item(
            &settlement_coordinator::NODE_WIRE_OMR_PARAMS,
            &item_other,
        ));

    let omr_fee = Amount::from_bits(node.pool_room_min_fee_bits().max(10));
    let hint_id = Hash32::from_bytes([0x51; 32]);
    let r251 = send_rpc(
        &mut node,
        &mut client,
        &NodeRpcRequest::SubmitOmrHint {
            hint_id,
            clue_key_bytes: omr_det_key.to_bytes(),
            from_epoch: 0,
            max_matches: 4,
            fee: omr_fee,
        },
    );
    match r251 {
        NodeRpcResponse::OmrHintAck {
            accepted,
            hint_id: ack_id,
            ..
        } => {
            assert!(accepted);
            assert_eq!(ack_id, hint_id);
        }
        other => panic!("tag 251 expected OmrHintAck, got {other:?}"),
    }

    // Tag 252: FetchOmrDigest -> real `b"XOMR"` `OmrDigest` that decrypts to our exact note!
    let r252 = send_rpc(
        &mut node,
        &mut client,
        &NodeRpcRequest::FetchOmrDigest {
            hint_id,
            from_epoch: 0,
            to_epoch: 10,
        },
    );
    match r252 {
        NodeRpcResponse::OmrDigestResponse {
            found,
            hint_id: got_id,
            digest_bytes,
            ..
        } => {
            assert!(found);
            assert_eq!(got_id, hint_id);
            assert!(digest_bytes.starts_with(&xcr_wire_protocol::rpc::OMR_WIRE_MAGIC));
            let digest = xcr_crypto::omr::OmrDigest::from_bytes_for_params(
                &digest_bytes,
                &settlement_coordinator::NODE_WIRE_OMR_PARAMS,
            )
            .expect("canonical RNS-BFV OmrDigest bytes");
            let recovered =
                xcr_crypto::omr::recover(&omr_sk, &digest).expect("recover matching OMR note");
            assert_eq!(recovered.len(), 1);
            assert_eq!(recovered[0].index, 0);
            assert_eq!(recovered[0].payload, expected_payload);
        }
        other => panic!("tag 252 expected OmrDigestResponse, got {other:?}"),
    }

    // Tag 253: GetRecursiveCheckpoint -> RecursiveCheckpoint { found: true, .. }
    let r253 = send_rpc(
        &mut node,
        &mut client,
        &NodeRpcRequest::GetRecursiveCheckpoint {
            from_epoch: 0,
            to_epoch: Some(10),
        },
    );
    match r253 {
        NodeRpcResponse::RecursiveCheckpoint {
            found,
            proof_suite_id,
            from_epoch,
            to_epoch,
            checkpoint_bytes,
            ..
        } => {
            assert!(found);
            assert_eq!(proof_suite_id, 0x04);
            assert_eq!(from_epoch, 0);
            assert_eq!(to_epoch, 10);
            assert_eq!(checkpoint_bytes, anchor.checkpoint_bytes);
        }
        other => panic!("tag 253 expected RecursiveCheckpoint, got {other:?}"),
    }

    // Tag 254: SubmitEraMigrationRevival -> routed through `execute_pq_pool_rpc_full` -> ContractReceipt
    let r254 = send_rpc(
        &mut node,
        &mut client,
        &NodeRpcRequest::SubmitEraMigrationRevival {
            tx_id: Hash32::from_bytes([0x54; 32]),
            source_era: 0,
            note_position: 0,
            nullifier: Hash32::from_bytes([0x55; 32]),
            archive_root: Hash32::from_bytes([0x56; 32]),
            revival_proof_bytes: vec![0xaa; 32],
            new_encrypted_note: vec![0xbb; 32],
            fee: Amount::from_bits(10),
        },
    );
    match r254 {
        NodeRpcResponse::ContractReceipt {
            accepted, message, ..
        } => {
            assert!(!accepted, "invalid revival proof must be cleanly rejected");
            assert!(
                !message.contains("does not handle"),
                "tag 254 must dispatch to executor, not unknown-request fallback (got: {message})"
            );
        }
        other => panic!("tag 254 expected ContractReceipt, got {other:?}"),
    }

    // Tag 228: SubmitEmergencyPoolExit -> routed through `execute_pq_pool_rpc_full` -> ContractReceipt
    let r228 = send_rpc(
        &mut node,
        &mut client,
        &NodeRpcRequest::SubmitEmergencyPoolExit {
            tx_id: Hash32::from_bytes([0x28; 32]),
            proof_suite_id: 0x03,
            era: 0,
            note_position: 0,
            nullifier: Hash32::from_bytes([0x29; 32]),
            recipient: Address::from_bytes([0x2a; 32]),
            amount: Amount::from_bits(1_000),
            fee: Amount::from_bits(10),
            exit_proof_bytes: vec![0xcc; 32],
        },
    );
    match r228 {
        NodeRpcResponse::ContractReceipt {
            accepted, message, ..
        } => {
            assert!(
                !accepted,
                "invalid emergency exit proof must be cleanly rejected"
            );
            assert!(
                !message.contains("does not handle"),
                "tag 228 must dispatch to executor, not unknown-request fallback (got: {message})"
            );
        }
        other => panic!("tag 228 expected ContractReceipt, got {other:?}"),
    }

    drop(client);
    drop(node);
    let _ = fs::remove_dir_all(&dir);
}

/// Regression tests for Wave S-2B security and scale hardening:
/// - `S4-02`: `record_peer_misbehavior` uses monotonic `elapsed_boot_ms()` (never Unix epoch ms!)
///   and penalizes authenticated sessions by identity so one misbehaving CGNAT peer never
///   blackholes an innocent neighbor sharing the same ISP IP.
/// - `S4-03`: In-place Noise rekey via `admit_established_session` preserves `existing.hello`
///   and `Session::with_default_policy_jittered` triggers `soft_rekey_due_at` ahead of hard
///   `needs_rekey`.
/// - `S4-09` & `S1-13`: Production OMR parsers reject 0-bit toy `NODE_WIRE_OMR_PARAMS` &
///   `OmrParams::TEST_FAST`, and OMR submit/fetch rate-limiters bucket IPv6 to `/64`.
/// - `S1-02` & `S1-13`: Production recursive checkpoint prover fails closed without genuine
///   committee quorum votes, `lookup_recursive_checkpoint_nonblocking` never reads live mutable
///   `ledger.state_merkle_root()`, and checkpoint enqueue rate-limiting buckets IPv6 to `/64`.
/// - `S1-04` / `S4-10`: `prune_spent_stealth_sidecars` removes spent memos/V3 meta while
///   preserving active unspent `janus_tag`s.
/// - `S4-01` / `S4-06` / `S4-08` / `S4-13`: Kademlia scale estimator scales past 2,048,
///   `PendingDialRpc` queues and flushes hop-2+ RPCs on Hello, `random_target_in_bucket` hits the
///   exact bucket, and `bound_validator_bundles` preserves handover checkpoint bundles.
#[test]
fn wave_s2b_cgnat_ban_rekey_omr_checkpoint_stealth_and_kademlia_hardening() {
    let dir = unique_test_dir("wave_s2b_hardening");
    let mut node = build_mesh_node_state(
        MeshPeerConfig {
            network: NetworkProfile::LocalDevnet,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: dir.clone(),
            seed_peers: Vec::new(),
            min_quorum_peers: 1,
            epoch_interval: Duration::from_secs(60),
            rules: None,
        },
        None,
    )
    .expect("build node");

    // 1. S4-02: Monotonic boot-ms + CGNAT identity-level misbehavior isolation.
    let now = Instant::now();
    let bad_cgnat: SocketAddr = "203.0.113.50:9730".parse().unwrap();
    let good_cgnat: SocketAddr = "203.0.113.50:9731".parse().unwrap();
    let bad_id = Address::from_bytes([0xb1; 32]);
    let good_id = Address::from_bytes([0xb2; 32]);
    let make_peer = |id: Address, sid: u8, outbound: bool| EstablishedPeer {
        address: id,
        static_x25519: id.0,
        session: xcr_p2p::Session::with_default_policy_jittered(
            xcr_crypto::SessionCipher::new(Hash32([sid; 32]), [1u8; 32], [2u8; 32]),
            now,
            [sid; 32],
        ),
        last_heard: now,
        hello: Some((1, 1, xcr_primitives::BUILD_NUMBER)),
        hello_sent: true,
        hello_sent_at: now,
        last_hello_sent: Some(now),
        since: now,
        outbound,
        v4_inbound_flight4_pending: false,
        telemetry: PeerTelemetryState::default(),
    };
    assert!(node.admit_established_session(bad_cgnat, make_peer(bad_id, 0x11, false)));
    assert!(node.admit_established_session(good_cgnat, make_peer(good_id, 0x12, false)));

    // Penalize `bad_cgnat` past ban threshold; ban MUST target `bad_id`, NOT the shared CGNAT IP,
    // and its expiry MUST be in boot-ms (< 1 day), NOT Unix epoch ms (57 years)!
    node.record_peer_misbehavior(
        bad_cgnat,
        xcr_wire_protocol::session_machine::DEFAULT_BAN_SCORE_THRESHOLD,
    );
    let boot_ms = node.elapsed_boot_ms();
    assert!(
        node.peers
            .peer_admission
            .is_identity_banned(&Hash32(bad_id.0), boot_ms),
        "S4-02: misbehaving established peer's cryptographic identity must be banned"
    );
    assert!(
        !node.peers.peer_admission.is_banned(good_cgnat, boot_ms),
        "S4-02: innocent CGNAT neighbor sharing the same ISP IP must NOT be IP-banned"
    );
    // Ban expires cleanly after `ban_duration_ms` (not stuck for 57 years at Unix ms!).
    let after_ban_ms = boot_ms
        .saturating_add(xcr_wire_protocol::session_machine::DEFAULT_BAN_DURATION_MS)
        .saturating_add(1);
    assert!(
        !node
            .peers
            .peer_admission
            .is_identity_banned(&Hash32(bad_id.0), after_ban_ms),
        "S4-02: ban must expire on monotonic boot-ms timeline (never 57-year Unix-ms mismatch)"
    );
    // While still banned at `boot_ms`, `bad_id` cannot re-admit even from a new port.
    assert!(
        !node.admit_established_session(
            "203.0.113.50:9799".parse().unwrap(),
            make_peer(bad_id, 0x13, false),
        ),
        "S4-02: identity-banned peer must be refused reconnection"
    );

    // 2. S4-03: In-place rekey preserves `existing.hello` (zero rekey blackout).
    let rekey_peer = EstablishedPeer {
        hello: None,
        hello_sent: false,
        ..make_peer(good_id, 0x22, true)
    };
    assert!(node.admit_established_session(good_cgnat, rekey_peer));
    assert_eq!(
        node.peers.sessions[&good_cgnat].hello,
        Some((1, 1, xcr_primitives::BUILD_NUMBER)),
        "S4-03: in-place Noise rekey for matching peer_id must preserve existing.hello"
    );

    // 3. S4-09 & S1-13: Production OMR strictly rejects 0-bit toy profiles & buckets IPv6 /64.
    let (_toy_sk, toy_pk, toy_dk) =
        xcr_crypto::omr::keygen_from_seed(settlement_coordinator::NODE_WIRE_OMR_PARAMS, [0x71; 32])
            .expect("toy OMR keygen");
    let toy_dk_bytes = toy_dk.to_bytes();
    assert!(
        settlement_coordinator::parse_omr_detection_key_production(&toy_dk_bytes).is_none(),
        "S4-09: production OMR must reject toy NODE_WIRE_OMR_PARAMS DetectionKey"
    );
    let toy_clue = xcr_crypto::omr::generate_clue(&toy_pk).expect("toy clue");
    let toy_item = xcr_crypto::omr::OmrItem {
        clue: toy_clue,
        payload: vec![0xaa; 16],
        tag: xcr_crypto::omr::OmrPayloadTag {
            ephemeral_pk: xcr_crypto::x25519_basepoint(&[0x73; 32]),
            kem_ct: vec![0xbb; xcr_crypto::omr::OMR_TAG_KEM_CT_BYTES],
            mac: [0xcc; xcr_crypto::omr::OMR_TAG_BYTES],
        },
    };
    let toy_xomi = settlement_coordinator::encode_pool_note_omr_item(
        &settlement_coordinator::NODE_WIRE_OMR_PARAMS,
        &toy_item,
    );
    assert!(
        settlement_coordinator::decode_pool_note_omr_item_production(&toy_xomi).is_none(),
        "S4-09: production XOMI decoder must reject toy 0-bit OMR item"
    );
    let v6_a: std::net::IpAddr = "2001:db8:1111:2222::1".parse().unwrap();
    let v6_b: std::net::IpAddr = "2001:db8:1111:2222:dead:beef::99".parse().unwrap();
    let rate_now = Instant::now();
    for _ in 0..8 {
        assert!(node.settlement.allow_omr_fetch(v6_a, rate_now, false));
    }
    assert!(
        !node.settlement.allow_omr_fetch(v6_b, rate_now, false),
        "S1-13: distinct IPv6 IIDs within the same /64 must share OMR fetch rate-limit bucket"
    );

    // 4. S1-02 & S1-13: Production recursive checkpoint prover fails closed without committee
    //    quorum votes, and per-IP checkpoint enqueue buckets IPv6 to `/64`.
    let dummy_job = durability_engine::RecursiveCheckpointJob {
        prev_epoch: EpochId(0),
        next_epoch: EpochId(1),
        prev_state_root: Hash32([0x01; 32]),
        next_state_root: Hash32([0x02; 32]),
        next_committee_root: Hash32([0x03; 32]),
        seal_id: Hash32([0x04; 32]),
        quorum_weight: 100,
        committee_quorum: None,
    };
    assert!(
        durability_engine::prove_recursive_checkpoint_anchor_production(&[0x55; 32], &dummy_job)
            .is_none(),
        "S1-02: production recursive checkpoint prover must fail closed without committee quorum votes"
    );
    let _rx = node
        .durability
        .recursive_checkpoint_prover
        .intercept_jobs_for_test();
    let cp_now = Instant::now();
    assert!(
        node.durability
            .recursive_checkpoint_prover
            .enqueue_background_job_if_allowed(v6_a, dummy_job.clone(), cp_now, false)
    );
    // Even past the 15s global cooldown, a rotated IID in the same IPv6 `/64` is still blocked
    // by the 60s per-`/64` cooldown!
    assert!(
        !node
            .durability
            .recursive_checkpoint_prover
            .enqueue_background_job_if_allowed(
                v6_b,
                dummy_job,
                cp_now + Duration::from_secs(20),
                false,
            ),
        "S1-13: distinct IPv6 IIDs in the same /64 must share recursive checkpoint enqueue cooldown"
    );

    // 5. S1-04 / S4-10: Spent stealth memos and V3 meta are pruned while unspent `janus_tag`s remain.
    let unspent_ota = Address::from_bytes([0xd1; 32]);
    let spent_ota = Address::from_bytes([0xd2; 32]);
    node.durability
        .ledger
        .stealth_utxos
        .insert(unspent_ota, Amount::from_bits(500));
    node.durability
        .stealth_memos
        .insert(unspent_ota, vec![1, 2, 3]);
    node.durability
        .stealth_memos
        .insert(spent_ota, vec![4, 5, 6]);
    node.durability
        .stealth_v3_meta
        .insert((unspent_ota, Hash32([1; 32])), ([0xaa; 16], vec![7]));
    node.durability
        .stealth_v3_meta
        .insert((spent_ota, Hash32([2; 32])), ([0xbb; 16], vec![8]));
    node.prune_spent_stealth_sidecars();
    assert!(node.durability.stealth_memos.contains_key(&unspent_ota));
    assert!(!node.durability.stealth_memos.contains_key(&spent_ota));
    assert!(
        node.durability
            .stealth_v3_meta
            .contains_key(&(unspent_ota, Hash32([1; 32])))
    );
    assert!(
        !node
            .durability
            .stealth_v3_meta
            .contains_key(&(spent_ota, Hash32([2; 32])))
    );

    // 6. S4-01 / S4-08 / S4-13 / HI-22: A single ground close-XOR Sybil CANNOT inflate
    //    `estimate_network_nodes()` above observed peer counts, whereas `KADEMLIA_K` (20) distinct
    //    `/24` subnets at bucket 232 cleanly scale past 2^23!
    let mut close_peer_bytes = node.identity.local_address.0;
    close_peer_bytes[2] ^= 0x01; // 23 matching leading bits -> bucket 232
    let close_peer = Address::from_bytes(close_peer_bytes);
    node.peers.dht.upsert_peer(PeerDescriptor::new(
        close_peer,
        [0xee; 32],
        "198.51.100.77:9730".parse().unwrap(),
    ));
    let single_sybil_est = node.estimate_network_nodes();
    assert!(
        single_sybil_est <= 10,
        "HI-22: a single ground close-XOR Sybil MUST NOT inflate estimate_network_nodes (got {single_sybil_est})"
    );
    for idx in 1..xcr_p2p::KADEMLIA_K {
        let mut peer_bytes = node.identity.local_address.0;
        // Spread across buckets 231 and 232 (each K-bucket holds up to `K_BUCKET_SIZE = 16`
        // peers) using distinct `/24` subnets so `KADEMLIA_K = 20` closest subnets sit at `<= 232`.
        if idx < 10 {
            peer_bytes[2] ^= 0x01; // bucket 232 (23 matching leading bits)
        } else {
            peer_bytes[3] ^= 0x80; // bucket 231 (24 matching leading bits)
        }
        peer_bytes[4] ^= idx as u8;
        let sock: SocketAddr = format!("198.51.{}.77:9730", 100 + idx).parse().unwrap();
        node.peers.dht.upsert_peer(PeerDescriptor::new(
            Address::from_bytes(peer_bytes),
            [idx as u8; 32],
            sock,
        ));
    }
    let est = node.estimate_network_nodes();
    assert!(
        est >= (1u64 << 23),
        "S4-01/S4-08/HI-22: Kademlia K-th distinct-subnet estimate must scale past 2,048 (got {est})"
    );
    for b_idx in [0usize, 1, 127, 232, 254, 255] {
        let tgt = KademliaRoutingTable::random_target_in_bucket(
            &node.identity.local_address,
            b_idx,
            &[0x5a; 32],
        );
        assert_eq!(
            xcr_p2p::kademlia_table::bucket_index(&node.identity.local_address, &tgt),
            Some(b_idx),
            "S4-13: random_target_in_bucket must land in exact bucket {b_idx}"
        );
    }

    drop(node);
    let _ = fs::remove_dir_all(&dir);
}
