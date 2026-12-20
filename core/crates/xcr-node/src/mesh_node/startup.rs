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

//! Starting a mesh peer: opening the data folder and ledger, building `NodeState` and running the loop.

use super::*;

/// Drops announcements and memos of stealth outputs that are already claimed, so a restart never
/// brings spent entries back into the `32,768`-entry announcement cap
/// (`docs/LONG_TERM_SUSTAINABILITY.md` item 9).
pub(super) fn prune_spent_stealth_entries(
    ledger: &PersistentLedger,
    announcements: &mut BTreeMap<Address, StealthAnnouncement>,
    memos: &mut BTreeMap<Address, Vec<u8>>,
) {
    let unspent = |addr: &Address| ledger.stealth_utxos.get(addr).is_some_and(|a| !a.is_zero());
    announcements.retain(|addr, _| unspent(addr));
    memos.retain(|addr, _| unspent(addr));
}

/// Default maximum number of hot accounts retained in RAM before cold eviction to
/// `DiskStateStore` (`[S2-EXIST-2]`).
pub const DEFAULT_MAX_HOT_ACCOUNTS: usize = 250_000;

/// Process-wide default for automatic `TestnetBeta` -> `Mainnet` midnight cutover (`[CRIT-1]`).
static AUTO_CUTOVER_TO_MAINNET: AtomicBool = AtomicBool::new(true);

/// Overrides the default automatic `TestnetBeta` -> `Mainnet` midnight cutover setting for this
/// process (`[CRIT-1]`).
pub fn set_auto_cutover_to_mainnet(enabled: bool) {
    AUTO_CUTOVER_TO_MAINNET.store(enabled, Ordering::Relaxed);
}

/// Returns whether automatic `TestnetBeta` -> `Mainnet` midnight cutover is enabled by default
/// (`true` unless explicitly disabled via [`set_auto_cutover_to_mainnet`] or `XCR_PIN_TESTNET=1`).
pub fn auto_cutover_to_mainnet_enabled() -> bool {
    AUTO_CUTOVER_TO_MAINNET.load(Ordering::Relaxed)
        && std::env::var_os("XCR_PIN_TESTNET").is_none_or(|v| v != "1")
}

/// Pure predicate deciding whether a running node on `network` should cleanly flush and exit for
/// the `2027-01-01T00:00:00Z` Mainnet launch cutover at `now_unix` (`[CRIT-1]`).
pub const fn should_cutover_to_mainnet(
    network: NetworkProfile,
    auto_cutover: bool,
    now_unix: u64,
) -> bool {
    matches!(network, NetworkProfile::TestnetBeta)
        && auto_cutover
        && now_unix >= MAINNET_GENESIS_UNIX
}

/// Additive runtime options for [`run_mesh_peer_with_options`] preserving full backwards
/// compatibility with [`MeshPeerConfig`].
#[derive(Clone, Debug)]
pub struct NodeRunOptions {
    /// Optional reward public key override (e.g., routing rewards into `wallet.xcr`).
    pub reward_pubkey_override: Option<PublicKey>,
    /// When `true` on `TestnetBeta`, cleanly flushes WAL/state and exits with
    /// [`NodeShutdownReason::MainnetCutoverReached`] at `MAINNET_GENESIS_UNIX` (`[CRIT-1]`).
    pub auto_cutover_to_mainnet: bool,
    /// Hot account RAM budget before cold accounts spill to `DiskStateStore` (`[S2-EXIST-2]`).
    pub max_hot_accounts: usize,
}

impl Default for NodeRunOptions {
    fn default() -> Self {
        Self {
            reward_pubkey_override: None,
            auto_cutover_to_mainnet: auto_cutover_to_mainnet_enabled(),
            max_hot_accounts: DEFAULT_MAX_HOT_ACCOUNTS,
        }
    }
}

/// Clean shutdown reason returned by [`run_mesh_peer_with_options`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeShutdownReason {
    /// Normal operator shutdown (`ShutdownDaemon` RPC or stop signal).
    Stopped,
    /// `TestnetBeta` crossed `MAINNET_GENESIS_UNIX` (`2027-01-01T00:00:00Z`) and cleanly flushed
    /// all state so the supervisor/CLI can launch `node-mainnet` (`[CRIT-1]`).
    MainnetCutoverReached,
}

/// Runs a live distributed P2P Credits node (`xcr-headless-node peer`).
pub fn run_mesh_peer(cfg: MeshPeerConfig) -> io::Result<()> {
    run_mesh_peer_with_reward_pubkey(cfg, None)
}

/// Runs a live distributed P2P Credits node crediting epoch rewards to `reward_pubkey_override`
/// (allowing `xcr-desktop` to route directly into an `XCRENC01`-encrypted user wallet).
pub fn run_mesh_peer_with_reward_pubkey(
    cfg: MeshPeerConfig,
    reward_pubkey_override: Option<PublicKey>,
) -> io::Result<()> {
    let opts = NodeRunOptions {
        reward_pubkey_override,
        ..NodeRunOptions::default()
    };
    let _ = run_mesh_peer_with_options(cfg, opts)?;
    Ok(())
}

/// Runs a live distributed P2P Credits node with explicit [`NodeRunOptions`] and returns why the
/// node stopped ([`NodeShutdownReason`]).
pub fn run_mesh_peer_with_options(
    cfg: MeshPeerConfig,
    opts: NodeRunOptions,
) -> io::Result<NodeShutdownReason> {
    let mut node = build_mesh_node_state_with_options(cfg, opts)?;
    // A lone development daemon (`LocalDevnet`, no peers) seals Epoch 0 before answering its
    // first RPC request so callers never observe an unsealed Epoch 0 under heavy CPU load.
    if node.cfg.network == NetworkProfile::LocalDevnet
        && node.cfg.min_quorum_peers <= 1
        && node.cfg.seed_peers.is_empty()
        && node.active_epoch == EpochId(0)
    {
        let preseal_deadline = Instant::now() + Duration::from_secs(10);
        while node.active_epoch == EpochId(0) && Instant::now() < preseal_deadline {
            node.drain_verified_work()?;
            let _ = node.maintenance()?;
            if node.active_epoch == EpochId(0) {
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
    // The boot guard stays until this process has sealed, or has stayed up for one epoch.
    // Clearing it at process start let a binary that dies in the mesh loop stay installed.
    let boot_epoch = node.active_epoch;
    let boot_started = Instant::now();
    let boot_window = node.cfg.epoch_interval.max(Duration::from_secs(1));
    let mut boot_marked = false;
    loop {
        match node.step()? {
            Flow::Continue => {
                if !boot_marked
                    && (node.active_epoch > boot_epoch || boot_started.elapsed() >= boot_window)
                {
                    crate::self_update::mark_boot_healthy(&node.cfg.data_dir);
                    boot_marked = true;
                }
            }
            Flow::Stop => return Ok(NodeShutdownReason::Stopped),
            Flow::MainnetCutover => {
                drop(node);
                return Ok(NodeShutdownReason::MainnetCutoverReached);
            }
            Flow::UpgradeRestart(new_exe) => {
                // Drop `node` first so `endpoint` closes `bind_addr` and worker pools stop cleanly!
                drop(node);
                crate::self_update::exec_or_spawn_updated_node(&new_exe)?;
                return Ok(NodeShutdownReason::Stopped);
            }
        }
    }
}

/// Enforces network-level consensus parameter pinning (`Boundary Audit P0.1`):
/// on `Mainnet` and `TestnetBeta` (`!network.allows_operator_consensus_overrides()`), custom
/// `cfg.rules`, non-canonical `min_quorum_peers`, and non-canonical `epoch_interval` overrides are
/// rejected fail-closed so no operator flag can fork a public network.
pub(super) fn validate_network_consensus_config(cfg: &MeshPeerConfig) -> io::Result<RuleSchedule> {
    if !cfg.network.allows_operator_consensus_overrides() {
        if cfg.rules.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "custom rule schedules are forbidden on {:?}; consensus rules are pinned",
                    cfg.network
                ),
            ));
        }
        let expected_quorum = cfg.network.min_genesis_quorum_peers();
        if cfg.min_quorum_peers != expected_quorum {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "min_quorum_peers={} is forbidden on {:?}; pinned to {}",
                    cfg.min_quorum_peers, cfg.network, expected_quorum
                ),
            ));
        }
        let expected_interval = Duration::from_millis(cfg.network.epoch_interval_ms());
        if cfg.epoch_interval != expected_interval {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "epoch_interval={:?} is forbidden on {:?}; pinned to {:?}",
                    cfg.epoch_interval, cfg.network, expected_interval
                ),
            ));
        }
        return Ok(RuleSchedule::for_network(cfg.network));
    }
    match cfg.rules.clone() {
        Some(schedule) if schedule.network() == cfg.network => Ok(schedule),
        Some(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the rule schedule given is for a different network",
        )),
        None => Ok(RuleSchedule::for_network(cfg.network)),
    }
}

#[allow(dead_code)]
pub(super) fn build_mesh_node_state(
    cfg: MeshPeerConfig,
    reward_pubkey_override: Option<PublicKey>,
) -> io::Result<NodeState> {
    build_mesh_node_state_with_options(
        cfg,
        NodeRunOptions {
            reward_pubkey_override,
            ..NodeRunOptions::default()
        },
    )
}

pub(super) fn build_mesh_node_state_with_options(
    cfg: MeshPeerConfig,
    opts: NodeRunOptions,
) -> io::Result<NodeState> {
    let reward_pubkey_override = opts.reward_pubkey_override;
    let auto_cutover_to_mainnet = opts.auto_cutover_to_mainnet;
    let max_hot_accounts = opts.max_hot_accounts.max(1);
    let mut floor_schedule = validate_network_consensus_config(&cfg)?;
    fs::create_dir_all(&cfg.data_dir)?;
    // [HIGH-4]: Recover any interrupted binary swap & sweep stale `.aside.*` files on startup.
    if let Ok(cur_exe) = std::env::current_exe() {
        let _ = crate::self_update::recover_interrupted_swap(&cfg.data_dir, &cur_exe);
    }
    check_data_folder_network(&cfg.data_dir, cfg.network)?;
    let identity = load_or_create_node_identity(&cfg.data_dir)?;
    let local_address = identity.address();
    let local_val_pk = identity.validator_public_key();
    let fallback_node_pubkey = match reward_pubkey_override {
        Some(pk) => pk,
        None => load_or_create_node_wallet_pubkey(&cfg.data_dir, cfg.network)?,
    };

    let wal_path = cfg.data_dir.join("credit.wal");
    if cfg.network == NetworkProfile::LocalDevnet
        && std::env::var_os("XCR_DEVNET_EDGE_RELAY").is_some_and(|v| v == "1")
        && !floor_schedule.rules_at(EpochId(0)).edge_relay_rewards
    {
        floor_schedule = floor_schedule
            .with_local_test_activation(EpochId(0), |r| r.edge_relay_rewards = true)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }
    let ledger = PersistentLedger::open_with_disk_state(
        &wal_path,
        cfg.data_dir.join("disk_state"),
        xcr_wal_store::DiskStateStoreConfig::default(),
    )?;
    // The money rules (`docs/UPGRADES.md` §12): a ledger holding more than the emission
    // schedule allows is never run on.
    xcr_epoch_kernel::money::check_issued_within_schedule(
        cfg.network,
        ledger
            .circulating_supply
            .bits()
            .saturating_add(ledger.total_burned.bits()),
        ledger.latest_epoch,
    )
    .map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {e}", wal_path.display()),
        )
    })?;
    let (mut stealth_announcements, mut stealth_extra_candidates) =
        load_stealth_announcements_hot_filtered(&cfg.data_dir, |addr| {
            ledger.stealth_utxos.get(addr).is_some_and(|a| !a.is_zero())
        });
    let mut stealth_memos = load_stealth_memos(&cfg.data_dir);
    let mut stealth_v3_meta = load_stealth_v3_meta(&cfg.data_dir);
    prune_spent_stealth_entries(&ledger, &mut stealth_announcements, &mut stealth_memos);
    let stealth_hot_order: VecDeque<Address> = stealth_announcements.keys().copied().collect();
    stealth_extra_candidates
        .retain(|addr, _| ledger.stealth_utxos.get(addr).is_some_and(|a| !a.is_zero()));
    stealth_v3_meta
        .retain(|(addr, _), _| ledger.stealth_utxos.get(addr).is_some_and(|a| !a.is_zero()));
    // Content-addressed directory of published stealth addresses (short codes, `xcrsid1_`).
    let stealth_directory = load_stealth_directory(&cfg.data_dir);
    let stealth_dir_order: VecDeque<Hash32> = stealth_directory.keys().copied().collect();
    // Ids recently asked of peers, so a lookup miss is relayed at most every few seconds.
    let stealth_id_requests: BTreeMap<Hash32, Instant> = BTreeMap::new();

    let mut endpoint =
        DatagramEndpoint::bind(cfg.bind_addr, 0x7270_0001, Duration::from_millis(4))?;
    endpoint.spawn_receive_thread()?;
    let actual_bind = endpoint.local_addr();
    let alt_transports =
        AltTransportManager::load_for_node(&cfg.data_dir, local_address, actual_bind);
    xcr_secrets::write_owner_only_file(
        &cfg.data_dir.join(xcr_secrets::BOUND_PORT_FILE),
        actual_bind.port().to_string().as_bytes(),
    )?;
    let raw_admin_token = xcr_secrets::load_or_create_admin_token(&cfg.data_dir)?;
    if let Err(e) = xcr_secrets::register_local_admin_token(actual_bind.port(), raw_admin_token) {
        eprintln!(
            "note: no per-user copy of the admin cookie ({e}); local commands need --admin-cookie {}",
            cfg.data_dir.join(xcr_secrets::ADMIN_COOKIE_FILE).display()
        );
    }
    let admin_token = xcr_secrets::ZeroizingSeed::new(raw_admin_token);

    let dht = KademliaRoutingTable::new(local_address);
    let nat_detector = NatDetector::new(actual_bind);
    let mut pending_handshakes: BTreeMap<SocketAddr, (InitiatorHandshake, Instant)> =
        BTreeMap::new();
    // Handshakes are for this network and run only, and both sides sign that.
    let inbound_handshakes = InboundHandshakes::new(handshake_network_id(
        cfg.network.chain_id(),
        cfg.network.run(),
    ));
    let sessions: BTreeMap<SocketAddr, EstablishedPeer> = BTreeMap::new();
    // Every peer identity heard from in the last 24 hours, for the "seen" count.
    let peers_seen: BTreeMap<Address, Instant> = BTreeMap::new();
    let last_peer_sweep = Instant::now();
    // Seeds are keyed as the transport reports senders: IPv4-mapped IPv6 unwrapped to IPv4.
    let mut known_targets: BTreeSet<SocketAddr> = cfg
        .seed_peers
        .iter()
        .map(|&a| xcr_p2p::canonical_peer_addr(a))
        .collect();
    // Peers from last time come first in importance: with them, the seed list isn't needed.
    known_targets.extend(load_saved_peers(&cfg.data_dir));
    // Anchors from last time: long-standing peers this node dialled. They are dialled before
    // anything else below, and the transport never evicts them for newcomers.
    let mut anchors = AnchorSet::load(&cfg.data_dir, Instant::now());
    anchors.forget(&actual_bind);
    known_targets.extend(anchors.addrs());
    known_targets.remove(&actual_bind);

    let mut rules = floor_schedule;
    install_persisted_signal_tally(&mut rules, &ledger);
    // A zero circulating balance is not Epoch 0: fees can burn the supply of a chain that has
    // already settled. Nothing has been settled only when the log still shows epoch 0, no coins
    // issued, none burned, and no miner balance. Otherwise the node resumes one epoch after the
    // last settlement. A certified seal of that epoch, when the chain has one, supplies the seed
    // and committee further down.
    let settled = ledger.latest_epoch.0 > 0
        || !ledger.circulating_supply.is_zero()
        || !ledger.total_burned.is_zero()
        || !ledger.miner_balances.is_empty();
    let mut active_epoch = if settled {
        EpochId(ledger.latest_epoch.0.saturating_add(1))
    } else {
        EpochId(0)
    };
    // When a certified seal closed the ledger's latest epoch, resume in the epoch that seal
    // opened — including after a burn has taken circulating supply back to zero. A seal past
    // the ledger was not committed with it and is dropped when the chain is opened.
    if settled
        && let Some(sealed) = retained_seal_epochs(&cfg.data_dir).into_iter().max()
        && sealed == ledger.latest_epoch.0
    {
        active_epoch = EpochId(sealed.saturating_add(1));
    }
    let local_reward_pk =
        resolve_epoch_reward_pubkey(&cfg.data_dir, active_epoch, &ledger, &fallback_node_pubkey);
    let mut active_epoch_seed = derive_epoch_seed(cfg.network, active_epoch, &Hash32::ZERO);
    let rehearse = genesis::devnet_genesis_standby_rehearsal(cfg.network);
    // Mainnet (and the devnet rehearsal) stays in standby at Epoch 0 until a verified header
    // chain has set the seed. A zero balance does not start the network, and it does not by
    // itself end standby. A node that already has a settled epoch is not in standby: it resumes
    // from the last certified seal.
    let mut standby_locked =
        (cfg.network == NetworkProfile::Mainnet || rehearse) && active_epoch == EpochId(0);
    // Mainnet leaves standby in exactly one way: a Bitcoin header chain that
    // `VerifiableGenesisBeacon::from_mainnet_bitcoin_chain` accepts against the checkpoint
    // compiled into this release. That checkpoint is still unset, so this build cannot unlock
    // Mainnet. A proof kept from an earlier run is checked again like any other; a bare block
    // hash (the old `genesis_beacon.txt` and `--genesis-beacon`) unlocks nothing. The
    // local-devnet rehearsal uses a separate easy checkpoint and never this path.
    let mut genesis_proof: Option<GenesisUnlock> = None;
    let mut verified_epoch0_seed: Option<Hash32> = None;
    let mut btc_genesis_unlock_unix = genesis::load_btc_unlock_unix(&cfg.data_dir);
    let beacon_file = cfg.data_dir.join("genesis_beacon.txt");
    let genesis_headers_file = cfg.data_dir.join("genesis_headers.bin");
    if rehearse
        && let Ok(raw_hdrs) = fs::read(&genesis_headers_file)
        && let Some(proof) = BitcoinGenesisChainProof::from_bytes(&raw_hdrs)
        && let Ok((b, crossing)) = VerifiableGenesisBeacon::verify_devnet_rehearsal_genesis_chain(
            current_unix_secs(),
            &proof,
        )
    {
        let epoch0_seed = b.derive_epoch0_seed();
        verified_epoch0_seed = Some(epoch0_seed);
        if active_epoch == EpochId(0) {
            active_epoch_seed = epoch0_seed;
        }
        if standby_locked {
            standby_locked = false;
            println!(
                "[GENESIS] devnet rehearsal Epoch 0 unlocked from the rehearsal Bitcoin header chain"
            );
        }
        let canonical = proof.canonical(&crossing);
        btc_genesis_unlock_unix = Some(genesis::extract_btc_unlock_unix(&b, &canonical));
        genesis_proof = Some(GenesisUnlock {
            proof: canonical,
            crossing_hash: crossing.block_hash,
        });
    } else if cfg.network == NetworkProfile::Mainnet
        && let Ok(raw_hdrs) = fs::read(&genesis_headers_file)
        && let Some(proof) = BitcoinGenesisChainProof::from_bytes(&raw_hdrs)
        && let Ok((b, crossing)) =
            VerifiableGenesisBeacon::from_mainnet_bitcoin_chain(current_unix_secs(), &proof)
    {
        let epoch0_seed = b.derive_epoch0_seed();
        verified_epoch0_seed = Some(epoch0_seed);
        // A node that is already out of standby still takes the Bitcoin-derived Epoch 0 seed.
        // The working seed of a later epoch stays the one its certified seal recorded.
        if active_epoch == EpochId(0) {
            active_epoch_seed = epoch0_seed;
        }
        standby_locked = false;
        let canonical = proof.canonical(&crossing);
        btc_genesis_unlock_unix = Some(genesis::extract_btc_unlock_unix(&b, &canonical));
        // Kept after `Epoch 0` too, to answer peers that join later.
        genesis_proof = Some(GenesisUnlock {
            proof: canonical,
            crossing_hash: crossing.block_hash,
        });
    }
    if rehearse && standby_locked {
        println!(
            "[GENESIS] devnet rehearsal standby: Epoch 0 is locked until the rehearsal Bitcoin header chain verifies"
        );
    }
    let btc_poll_stop = Arc::new(AtomicBool::new(!standby_locked));
    let btc_proof_rx = if standby_locked && MAINNET_BTC_GENESIS_CHECKPOINT.is_some() {
        let (tx, rx) = mpsc::channel::<BitcoinGenesisChainProof>();
        let stop = Arc::clone(&btc_poll_stop);
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if current_unix_secs() >= MAINNET_GENESIS_UNIX
                    && let Some(proof) =
                        crate::btc_genesis_fetch::try_fetch_mainnet_bitcoin_genesis_chain()
                {
                    let _ = tx.send(proof);
                    break;
                }
                for _ in 0..30 {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    thread::sleep(Duration::from_secs(1));
                }
            }
        });
        Some(rx)
    } else {
        None
    };

    // [CRIT-2] / [S3-09]: Enable signed LAN rendezvous discovery for both explicit private LAN
    // binds AND wildcard `0.0.0.0:port` / `[::]:port` binds (never loopback) using
    // `LanRendezvousBeacon::bind_for_local_bind`.
    let explicit_lan_enable =
        std::env::var_os("XCR_ENABLE_LAN_DISCOVERY").is_some_and(|v| v == "1");
    let lan_bind_eligible = xcr_p2p::is_lan_discovery_bind_eligible(actual_bind);
    let lan_beacon = if cfg.network != NetworkProfile::LocalDevnet
        && (lan_bind_eligible || (explicit_lan_enable && !actual_bind.ip().is_loopback()))
    {
        LanRendezvousBeacon::bind_for_local_bind(
            actual_bind,
            cfg.network.chain_id(),
            cfg.network.run(),
            local_address,
            identity.static_pub(),
        )
        .ok()
    } else {
        None
    };

    let (last_seal_time_unix, last_seal_shares) = load_last_seal_shares(&cfg.data_dir);
    let mut share_dag =
        new_share_dag_with_history(&rules, active_epoch, active_epoch_seed, &last_seal_shares);
    // Maps validator `author` -> `(validator_pubkey, miner_reward_account_pubkey)`.
    let mut share_meta: BTreeMap<Address, (PublicKey, PublicKey)> = BTreeMap::new();
    let non_equivocation_locks: BTreeMap<(Address, u64), Hash32> = BTreeMap::new();
    let payment_guards = payment_guards::PaymentGuards::load(&cfg.data_dir)?;
    let mut committee: Option<QuorumCommittee> = None;
    let mut endurance_pool = SecurityEndurancePool::new();
    let mut unsettled_fee_bits: i128 = 0;
    let boot_instant = Instant::now();
    let epoch_started_at = boot_instant;
    let mut has_mined_current_epoch = false;
    let awaiting_initial_sync = !known_targets.is_empty();
    let wan_sync = InFlightWanSync::default();
    let failed_sync_peers: BTreeMap<SocketAddr, Instant> = BTreeMap::new();

    // Bootstrap seed node (no `--seed` flags) mines its Genesis Epoch-0 PoNC share immediately:
    if !standby_locked && !awaiting_initial_sync && active_epoch == EpochId(0) {
        let r0 = rules.rules_at(EpochId(0));
        let sig0 = rules.share_signal_bits_at(EpochId(0));
        let own_share = ComputeShare::mine_cpu_share_with_signals(
            EpochId(0),
            &active_epoch_seed,
            local_address,
            own_share_reward(r0, &local_reward_pk),
            vec![],
            0,
            sig0,
            r0.min_cpu_zero_bits,
            &r0.ponc_vm,
        );
        share_dag
            .submit_share(own_share)
            .expect("valid local genesis share");
        share_meta.insert(local_address, (local_val_pk, local_reward_pk));
        has_mined_current_epoch = true;
    }

    let bg_ponc_pool =
        BackgroundPoncPool::spawn(local_address, cfg.epoch_interval >= Duration::from_secs(5));
    bg_ponc_pool.sync_epoch(
        active_epoch,
        active_epoch_seed,
        own_share_reward(rules.rules_at(active_epoch), &local_reward_pk),
        rules.share_signal_bits_at(active_epoch),
        share_dag.min_difficulty_q8,
        share_dag.weight_base_q8,
        rules.rules_at(active_epoch),
        !standby_locked && !awaiting_initial_sync,
    );
    let bg_gpu_zk_pool =
        BackgroundGpuZkPool::spawn(local_address, cfg.epoch_interval >= Duration::from_secs(5));
    let epoch_start_tx_count = ledger.finalized_txs.len();

    let next_vote_req_id = 1u64;
    let pending_votes: BTreeMap<u64, PendingQuorumRequest> = BTreeMap::new();
    // Adaptive batched voting (D6): votes this validator owes, waiting for the next signature.
    let vote_queue: Vec<QueuedVote> = Vec::new();
    let vote_queue_since: Option<Instant> = None;
    let vote_cache = VerifiedVoteCache::default();
    let committee_history: VecDeque<QuorumCommittee> = VecDeque::new();
    // Hybrid validator key bundles (§6.3), needed to check votes. Seeded with our own.
    let mut validator_bundles: BTreeMap<Address, HybridKeyBundle> = BTreeMap::new();
    // Restore the epoch state the log doesn't hold, if it belongs to the epoch the log
    // resumes in. A peer that syncs afterwards replaces it with the network's state.
    if active_epoch > EpochId(0)
        && let Some(saved) = load_epoch_state(&cfg.data_dir)
        && saved.active_epoch == active_epoch
    {
        active_epoch_seed = saved.active_epoch_seed;
        share_dag =
            new_share_dag_with_history(&rules, active_epoch, active_epoch_seed, &last_seal_shares);
        endurance_pool.balance = saved.endurance_balance;
        unsettled_fee_bits = saved.unsettled_fee_bits;
        for b in saved.bundles {
            let addr = PublicKey {
                scheme: SignatureScheme::HybridSchnorr25519MlDsa65,
                merkle_root: b.commitment(),
            }
            .to_address();
            validator_bundles.insert(addr, b);
        }
        if !saved.members.is_empty() {
            committee = Some(QuorumCommittee::new(active_epoch, saved.members));
        }
    }
    // The chain of seals this node applied. The last one recorded is certified, so it, not the
    // epoch state file, says what the epoch's seed and committee are and what the Endurance
    // Pool holds. A node whose ledger is past Epoch 0 with no certified record of the seal that
    // opened its epoch (a data folder from before seals were recorded, or a damaged one) has no
    // committee it can trust and syncs the network's state, checking it from Epoch 0.
    let mut seal_chain = seal_chain_store::SealChainStore::open(
        &cfg.data_dir,
        cfg.network.chain_domain(),
        cfg.network,
        active_epoch,
    )?;
    let epoch0_seed = match seal_chain.genesis() {
        Some(genesis) => genesis.header.epoch_seed,
        None if active_epoch == EpochId(0) => active_epoch_seed,
        None => verified_epoch0_seed
            .unwrap_or_else(|| derive_epoch_seed(cfg.network, EpochId(0), &Hash32::ZERO)),
    };
    if active_epoch > EpochId(0) {
        match seal_chain.last() {
            Some(last) if last.header.epoch.0 + 1 == active_epoch.0 => {
                active_epoch_seed = last.header.next_epoch_seed;
                endurance_pool.balance = last.header.endurance_after;
                let mut certified = last.elected_committee();
                for member in certified.members_missing_key_bundles() {
                    if let Some(bundle) = validator_bundles
                        .get(&member)
                        .or_else(|| seal_chain.bundles.get(&member))
                    {
                        certified.attach_key_bundle(bundle);
                    }
                }
                committee = Some(certified);
                share_dag = new_share_dag_with_history(
                    &rules,
                    active_epoch,
                    active_epoch_seed,
                    &last_seal_shares,
                );
            }
            _ => {
                eprintln!(
                    "[seal] no certified record of the seal that opened epoch {}: syncing the \
                     network's state",
                    active_epoch.0
                );
                committee = None;
            }
        }
    }
    let saved_epoch_state: Option<EpochStateSnapshot> = None;
    let epoch_state_writer = EpochStateWriter::spawn(cfg.data_dir.clone())?;
    let rules_now = rules.rules_at(active_epoch);
    let fee_rooms = xcr_primitives::LaneFeeMarket::new_with_capacities(
        rules_now.min_base_fee_bits,
        rules_now.elastic_fee_rooms,
        rules_now.fast_path_lane_capacity as usize,
        rules_now.seal_lane_capacity as usize,
        rules_now.shielded_lane_capacity as usize,
    );
    let seal_snapshots = seal_snapshot_store::load_seal_snapshots(&cfg.data_dir, active_epoch);
    // [CRIT-4]: If a crash happened right after `seal_chain.append` + `commit_group` before
    // `seal_chain_root.bin` was written, recover the non-zero commitment from the matching pinned
    // seal snapshot (or recompute from the ledger) instead of attesting all-zero `state_root`.
    if active_epoch > EpochId(0)
        && seal_chain.last_commitment().is_zero()
        && let Some(last) = seal_chain.last()
        && last.header.epoch.0 + 1 == active_epoch.0
    {
        let recovered = seal_snapshots
            .iter()
            .find(|s| s.epoch == last.header.epoch)
            .map(|s| s.commitment)
            .filter(|c| !c.is_zero())
            .unwrap_or_else(|| {
                let width = rules.rules_at(active_epoch).state_commitment_width;
                ledger.state_commitment(width)
            });
        if !recovered.is_zero() {
            seal_chain.note_commitment(&cfg.data_dir, recovered);
        }
    }
    let seal_snapshot_writer = seal_snapshot_store::SealSnapshotWriter::spawn(&cfg.data_dir)?;
    // Ids start at a random point, so a restarted node's gossip isn't taken for duplicates.
    let gossip_outbox = GossipOutbox::new(u64::from_le_bytes(
        xcr_crypto::os_random_32()[..8].try_into().unwrap_or([1; 8]),
    ));
    validator_bundles.insert(local_address, identity.validator_key_bundle().clone());
    // Peers we have sent our own validator bundle to on their current session.
    let bundle_sent_to: BTreeSet<SocketAddr> = BTreeSet::new();
    let swap_offers: BTreeMap<Hash32, (u64, Vec<u8>)> = BTreeMap::new();
    // Key bundles don't change the state root (they hash to stored commitments), so their count
    // is part of the snapshot key.
    // Ids start at a random point, so a joiner can't mistake a restarted peer's new
    // snapshot for the one it was paging through.
    let sync_snapshots: SyncSnapshotCache<SyncSnapshotKey, SyncPages> = SyncSnapshotCache::new(
        u64::from_le_bytes(xcr_crypto::os_random_32()[..8].try_into().unwrap_or([1; 8])),
    );
    let chain = cfg.network.chain_domain();
    let bp_pool = BulletproofVerifierPool::new(chain);
    // Payments whose signature and Bulletproof have both been checked, keyed by id together
    // with the exact commitment and signature bytes.
    let verified_cache: BTreeMap<Hash32, ([u8; 32], Hash32)> = BTreeMap::new();
    let in_flight_peer_votes: BTreeMap<Hash32, Vec<(SocketAddr, u64)>> = BTreeMap::new();
    let in_flight_client_txs: BTreeSet<Hash32> = BTreeSet::new();
    let pool_book = PoolSpendBook::open(&cfg.data_dir)?;
    let mut commit_tracker = CommitTracker::open(&cfg.data_dir)?;
    commit_tracker.note_epoch_opened(active_epoch, last_seal_time_unix);
    let contract_ops = contract_ops::ContractOps::open(&cfg.data_dir)?;
    let mut handshake_counter = 1u64;
    let last_maintenance = Instant::now() - Duration::from_secs(1);
    let last_wal_flush = Instant::now();
    let last_anti_entropy = Instant::now();
    let last_peer_gossip = Instant::now() - Duration::from_secs(1);

    // Mainnet trusts a pinned launch key. Without one its updater refuses every release,
    // with no unsigned fallback (docs/UPGRADES.md §11).
    let release_authority = crate::self_update::release_authority_for_network(cfg.network)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut swarm_updater = match release_authority {
        Some(authority) => crate::self_update::NodeSwarmUpdater::open(
            cfg.data_dir.clone(),
            local_address,
            crate::self_update::current_node_auto_update_mode(),
            authority,
        )
        .with_network(cfg.network),
        None => {
            eprintln!(
                "[self-update] WARNING: this Mainnet build has no pinned release authority. \
                 Automatic updates are OFF and every release is refused. Pin the launch key \
                 and ship a build that contains it (docs/KEY_CEREMONY.md)."
            );
            crate::self_update::NodeSwarmUpdater::open_refusing(cfg.data_dir.clone(), local_address)
                .with_network(cfg.network)
        }
    };
    swarm_updater.adopt_ledger_handover(ledger.release_keys_retired_at_epoch());

    println!(
        "READY bind={} peer_id={} state_root={}",
        actual_bind,
        local_address,
        ledger.state_merkle_root()
    );
    io::stdout().flush()?;
    eprintln!(
        "[upgrade] protocol version {} at epoch {} (this release knows up to {}); scheduled: {}",
        rules.rules_at(active_epoch).version,
        active_epoch.0,
        rules.max_known_version(),
        match rules.upcoming(active_epoch).as_slice() {
            [] => "none".to_owned(),
            ups => ups
                .iter()
                .map(|(v, e)| format!("v{v} at epoch {}", e.0))
                .collect::<Vec<_>>()
                .join(", "),
        }
    );

    // Anchors first, so they are the first handshakes in flight; then everyone else.
    let anchor_addrs = anchors.addrs();
    for &anchor in &anchor_addrs {
        endpoint.set_peer_protected(anchor, true);
    }
    let dial_order = anchor_addrs
        .iter()
        .chain(known_targets.iter().filter(|addr| !anchors.contains(addr)));
    for &seed_addr in dial_order {
        initiate_handshake(
            &mut endpoint,
            &identity,
            inbound_handshakes.network_id(),
            seed_addr,
            &mut pending_handshakes,
            &mut handshake_counter,
        )?;
    }

    let initial_last_peer_discovery = (!cfg.seed_peers.is_empty()).then(Instant::now);
    let (consensus_clock, prev_cert_mtp_unix) = seal_chain.reconstruct_consensus_clock(
        last_seal_time_unix,
        active_epoch,
        cfg.epoch_interval,
    );
    let mut seal = seal_agreement::SealAgreement::new(last_seal_time_unix);
    seal.prev_cert_mtp_unix = prev_cert_mtp_unix;
    let mut relay_book = relay_rewards::RelayBook::new(active_epoch);
    relay_book.seed_peer_reward_addrs(&last_seal_shares);
    let bft_dag = bft_dag_ordering::BftDagCoordinator::load(&cfg.data_dir, active_epoch)?;
    let stealth_log = stealth_store::StealthIndexedLog::open(&cfg.data_dir, active_epoch)?;
    let peer_admission = new_peer_admission_table(&cfg.seed_peers);
    let shard_controller = xcr_consensus::sharding::ShardSplitController::new(
        0,
        xcr_consensus::sharding::DEFAULT_SHARD_SPLIT_SUSTAINED_EPOCHS,
    );
    let active_shard_id = shard_controller.config.shard_for_address(&local_address);
    let mut node = NodeState {
        active_epoch,
        active_epoch_seed,
        actual_bind,
        admin_token,
        alt_transports,
        awaiting_initial_sync,
        beacon_file,
        bft_dag,
        bg_gpu_zk_pool,
        bg_ponc_pool,
        boot_instant,
        bp_pool,
        btc_proof_rx,
        btc_poll_stop,
        btc_genesis_unlock_unix,
        auto_cutover_to_mainnet,
        max_hot_accounts,
        shard_controller,
        active_shard_id,
        bundle_sent_to,
        cfg,
        chain,
        commit_tracker,
        committee,
        committee_history,
        consensus_clock,
        dht,
        dial_cursor: 0,
        dial_failures: BTreeMap::new(),
        cookie_requested_at: BTreeMap::new(),
        discovered_candidates: DiscoveredCandidatePool::default(),
        eclipse_pool: xcr_p2p::EclipseSafeCandidatePool::new(),
        omr_hints: BTreeMap::new(),
        omr_hint_order: VecDeque::new(),
        endpoint,
        endurance_pool,
        epoch_start_tx_count,
        epoch_started_at,
        epoch_state_writer,
        fee_rooms,
        failed_sync_peers,
        genesis_headers_file,
        genesis_proof,
        genesis_proof_served: BTreeMap::new(),
        genesis_proof_asked: (Instant::now(), 0),
        gossip_outbox,
        handshake_counter,
        has_mined_current_epoch,
        identity,
        in_flight_client_txs,
        in_flight_peer_votes,
        in_flight_pool_spends: BTreeMap::new(),
        in_flight_sender_nonces: BTreeSet::new(),
        inbound_handshakes,
        hello_backoff: BTreeMap::new(),
        saved_peers: Vec::new(),
        anchors,
        known_targets,
        rehandshake_at: BTreeMap::new(),
        lan_beacon,
        last_anti_entropy,
        last_epoch_difficulty_q8: None,
        last_maintenance,
        last_peer_gossip,
        last_peer_sweep,
        last_seal_shares,
        last_upgrade_warning: None,
        last_stealth_flush: Instant::now(),
        last_wal_flush,
        ledger,
        local_address,
        fallback_node_pubkey,
        local_reward_pk,
        local_val_pk,
        last_reward_policy_check: Instant::now(),
        last_peer_discovery_refresh: initial_last_peer_discovery,
        peer_discovery_rx: None,
        main_loop_mine_epoch: active_epoch,
        main_loop_mine_nonce: active_epoch.0.wrapping_mul(131).wrapping_add(1),
        nat_detector,
        next_vote_req_id,
        non_equivocation_locks,
        peer_admission,
        peers_seen,
        pending_handshakes,
        pending_hole_punch_plans: BTreeMap::new(),
        hole_punch_rendezvous_limits: BTreeMap::new(),
        pending_votes,
        pending_pool_votes: BTreeMap::new(),
        pending_stealth_gossip: VecDeque::new(),
        pool_bad_proof_sources: BTreeMap::new(),
        pool_book,
        private_relay: dandelion_relay::PrivateRelay::new(),
        relay_book,
        reserved_seal_accounts: None,
        rules,
        saved_epoch_state,
        seal,
        seal_chain,
        handovers: handovers::HandoverGossip::default(),
        epoch0_seed,
        seal_snapshots,
        seal_snapshot_writer,
        sessions,
        share_dag,
        share_meta,
        sketch_tracker: xcr_p2p::GossipSketchTracker::for_node(&local_address),
        sketch_peer_cursor: 0,
        last_sketch_flush: Instant::now(),
        sketch_peer_sent: BTreeMap::new(),
        inbound_sketch_limits: BTreeMap::new(),
        rpc_rate_limiter: RpcRateLimiter::default(),
        p2p_request_budget: P2pRequestBudget::default(),
        standby_locked,
        stark_pool: PoolStarkVerifierPool::new(),
        stealth_announcements,
        stealth_hot_order,
        stealth_log,
        stealth_dir_order,
        stealth_directory,
        stealth_disk_dirty: false,
        stealth_extra_candidates,
        stealth_id_requests,
        stealth_memos,
        stealth_v3_meta,
        swap_offers,
        contract_ops,
        sealed_stealth: None,
        payment_guards,
        last_reserve_request: None,
        swarm_updater,
        sync_snapshots,
        unsettled_fee_bits,
        validator_bundles,
        verified_cache,
        verified_shares_cache: HashMap::new(),
        in_flight_ponc_shares: BTreeSet::new(),
        verified_seal_cache: BTreeMap::new(),
        kademlia_driver: xcr_p2p::KademliaQueryDriver::new(Some(local_address)),
        endpoint_store: xcr_p2p::PeerEndpointStore::new(),
        committee_endpoints: BTreeMap::new(),
        endpoint_publish_seq: 0,
        last_endpoint_publish: None,
        last_kademlia_prune: None,
        kademlia_bucket_refreshed: [None; 256],
        last_committee_lookup: Instant::now() - Duration::from_secs(10),
        hole_punch_relay: xcr_p2p::HolePunchRelay::new(),
        forwarded_vote_requests: BTreeMap::new(),
        relayed_vote_origins: BTreeMap::new(),
        reconcile_retry_cursor: 0,
        reconcile_sends_last_tick: 0,
        pending_durable_receipts: Vec::new(),
        vote_cache,
        vote_reissue_guard: BTreeMap::new(),
        vote_queue,
        vote_queue_since,
        wan_sync,
    };
    node.restore_payment_guards();
    Ok(node)
}

#[cfg(test)]
mod consensus_pinning_tests {
    use super::*;

    fn cfg_for(
        network: NetworkProfile,
        min_quorum_peers: usize,
        epoch_interval: Duration,
        rules: Option<RuleSchedule>,
    ) -> MeshPeerConfig {
        MeshPeerConfig {
            network,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: PathBuf::from("unused-for-config-validation"),
            seed_peers: Vec::new(),
            min_quorum_peers,
            epoch_interval,
            rules,
        }
    }

    #[test]
    fn mainnet_and_testnet_beta_reject_operator_consensus_overrides_while_devnet_allows_them() {
        for network in [NetworkProfile::Mainnet, NetworkProfile::TestnetBeta] {
            let pinned_quorum = network.min_genesis_quorum_peers();
            let pinned_interval = Duration::from_millis(network.epoch_interval_ms());
            assert_eq!(pinned_quorum, 3);
            assert_eq!(pinned_interval, Duration::from_secs(60));

            // Canonical configuration succeeds.
            let ok_cfg = cfg_for(network, pinned_quorum, pinned_interval, None);
            let schedule = validate_network_consensus_config(&ok_cfg)
                .expect("canonical public network parameters must pass");
            assert_eq!(schedule.network(), network);

            // Custom rules override is rejected fail-closed.
            let bad_rules = cfg_for(
                network,
                pinned_quorum,
                pinned_interval,
                Some(RuleSchedule::for_network(network)),
            );
            let err = validate_network_consensus_config(&bad_rules)
                .expect_err("custom rules must be rejected on public networks");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

            // Lowered min_quorum_peers override is rejected fail-closed.
            for bad_quorum in [1usize, 2, 4] {
                let bad_q = cfg_for(network, bad_quorum, pinned_interval, None);
                let err = validate_network_consensus_config(&bad_q)
                    .expect_err("non-canonical min_quorum_peers must be rejected");
                assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            }

            // Shortened epoch_interval override is rejected fail-closed.
            let bad_interval = cfg_for(network, pinned_quorum, Duration::from_millis(700), None);
            let err = validate_network_consensus_config(&bad_interval)
                .expect_err("non-canonical epoch_interval must be rejected");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }

        // LocalDevnet permits custom overrides for local development and testing.
        let dev_rules = RuleSchedule::for_network(NetworkProfile::LocalDevnet)
            .with_local_test_activation(EpochId(0), |r| r.edge_relay_rewards = true)
            .unwrap();
        let dev_cfg = cfg_for(
            NetworkProfile::LocalDevnet,
            1,
            Duration::from_millis(700),
            Some(dev_rules),
        );
        let dev_schedule = validate_network_consensus_config(&dev_cfg)
            .expect("LocalDevnet must allow operator consensus overrides");
        assert!(dev_schedule.rules_at(EpochId(0)).edge_relay_rewards);
    }
}
