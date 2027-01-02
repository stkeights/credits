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
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NodeShutdownReason {
    /// Normal operator shutdown (`ShutdownDaemon` RPC or stop signal).
    Stopped,
    /// `TestnetBeta` crossed `MAINNET_GENESIS_UNIX` (`2027-01-01T00:00:00Z`) and cleanly flushed
    /// all state so the supervisor/CLI can launch `node-mainnet` (`[CRIT-1]`).
    MainnetCutoverReached,
    /// A verified 5-gate self-update binary swap completed and flushed `node`; the supervisor must
    /// release any outer process lock (`node.lock`) BEFORE invoking
    /// [`crate::self_update::exec_or_spawn_updated_node`] (`[20 HIGH-09]`).
    UpgradeRestart(PathBuf),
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
    if let NodeShutdownReason::UpgradeRestart(new_exe) = run_mesh_peer_with_options(cfg, opts)? {
        crate::self_update::exec_or_spawn_updated_node(&new_exe)?;
    }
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
    if node.config.cfg.network == NetworkProfile::LocalDevnet
        && node.config.cfg.min_quorum_peers <= 1
        && node.config.cfg.seed_peers.is_empty()
        && node.consensus.active_epoch == EpochId(0)
    {
        let preseal_deadline = Instant::now() + Duration::from_secs(10);
        while node.consensus.active_epoch == EpochId(0) && Instant::now() < preseal_deadline {
            node.drain_verified_work()?;
            let _ = node.maintenance()?;
            if node.consensus.active_epoch == EpochId(0) {
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
    // The boot guard stays until this process has sealed, or has stayed up for one epoch.
    // Clearing it at process start let a binary that dies in the mesh loop stay installed.
    let boot_epoch = node.consensus.active_epoch;
    let boot_started = Instant::now();
    let boot_window = node.config.cfg.epoch_interval.max(Duration::from_secs(1));
    let mut boot_marked = false;
    loop {
        match node.step()? {
            Flow::Continue => {
                if !boot_marked
                    && (node.consensus.active_epoch > boot_epoch
                        || boot_started.elapsed() >= boot_window)
                {
                    crate::self_update::mark_boot_healthy(&node.config.cfg.data_dir);
                    boot_marked = true;
                }
            }
            Flow::Stop => {
                crate::logging::log_event(
                    crate::logging::LogLevel::Info,
                    "node.lifecycle",
                    "graceful shutdown requested; flushing WAL and exiting",
                );
                let _ = node.durability.ledger.flush_wal();
                local_telemetry::clear_local_node_telemetry(node.config.cfg.network);
                drop(node);
                return Ok(NodeShutdownReason::Stopped);
            }
            Flow::MainnetCutover => {
                crate::logging::log_event(
                    crate::logging::LogLevel::Info,
                    "node.lifecycle",
                    "Mainnet genesis cutover reached; flushing WAL and exiting",
                );
                let _ = node.durability.ledger.flush_wal();
                local_telemetry::clear_local_node_telemetry(node.config.cfg.network);
                drop(node);
                return Ok(NodeShutdownReason::MainnetCutoverReached);
            }
            Flow::UpgradeRestart(new_exe) => {
                crate::logging::log_event(
                    crate::logging::LogLevel::Info,
                    "node.lifecycle",
                    "authorized self-update staged; flushing WAL for restart",
                );
                let _ = node.durability.ledger.flush_wal();
                local_telemetry::clear_local_node_telemetry(node.config.cfg.network);
                // Drop `node` first so `endpoint` closes `bind_addr` and worker pools stop cleanly,
                // then return `UpgradeRestart(new_exe)` so supervisors (such as `xcr-console-node`)
                // drop outer locks (`node.lock`) BEFORE spawning the replacement binary (`20 HIGH-09`).
                drop(node);
                return Ok(NodeShutdownReason::UpgradeRestart(new_exe));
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
    // Wire hardware-accelerated verified cryptographic backend at node startup and log explicitly
    // (Item 13: never silently discard `install_simd_backend()` outcome).
    // Note: in unoptimized `xcr-node` unit tests (`cfg(all(test, debug_assertions))`),
    // `xcr-core/Cargo.toml` builds `xcr-crypto` at `opt-level = 2` but `xcr-crypto-simd` at
    // `opt-level = 0`; verifying bit-exact parity without replacing the `opt-level = 2` global
    // backend avoids ~100x debug slowdown in `SLH-DSA-256s` and recursive STARK tests while
    // every production binary and `--release` test installs `SimdBackend` globally.
    #[cfg(not(all(test, debug_assertions)))]
    match xcr_crypto_simd::install_simd_backend() {
        Ok(backend) => {
            crate::logging::log_event(
                crate::logging::LogLevel::Info,
                "crypto",
                &format!(
                    "SIMD backend parity-verified and installed ({:?})",
                    backend.capabilities()
                ),
            );
        }
        Err(xcr_crypto::BackendParityError::AlreadyRegistered) => {
            // Normal when multiple nodes initialize in one process (e.g. testnet/integration tests).
        }
        Err(err) => {
            crate::logging::log_event(
                crate::logging::LogLevel::Error,
                "crypto",
                &format!(
                    "SIMD backend failed parity verification ({err:?}); continuing on scalar fallback"
                ),
            );
        }
    }
    #[cfg(all(test, debug_assertions))]
    {
        let backend = xcr_crypto_simd::SimdBackend::detect();
        if let Err(err) = backend.verify_bit_exact() {
            crate::logging::log_event(
                crate::logging::LogLevel::Error,
                "crypto",
                &format!(
                    "SIMD backend failed parity verification ({err:?}); continuing on scalar fallback"
                ),
            );
        }
    }
    let operational_pins = MainnetOperationalPins::compiled_default();
    let reward_pubkey_override = opts.reward_pubkey_override;
    let auto_cutover_to_mainnet = opts.auto_cutover_to_mainnet;
    let max_hot_accounts = opts.max_hot_accounts.max(1);
    let mut floor_schedule = validate_network_consensus_config(&cfg)?;
    xcr_secrets::create_owner_only_dir(&cfg.data_dir)?;
    // [HIGH-4]: Recover any interrupted binary swap & sweep stale `.aside.*` files on startup.
    if let Ok(cur_exe) = std::env::current_exe() {
        let _ = crate::self_update::recover_interrupted_swap(&cfg.data_dir, &cur_exe);
    }
    check_data_folder_network_with_pins(&cfg.data_dir, cfg.network, &operational_pins)?;
    let (identity, node_seed) = load_or_create_node_identity_with_seed(&cfg.data_dir)?;
    let (agile_identity, prefer_handshake_v4) = agile_identity_for_seed(node_seed, &identity);
    let checkpoint_rpo_seed = derive_checkpoint_rpo_seed(&node_seed);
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
    if cfg.network == NetworkProfile::LocalDevnet
        && std::env::var_os("XCR_DEVNET_KEY_ROTATION").is_some_and(|v| v == "1")
        && !floor_schedule.rules_at(EpochId(0)).key_rotation.enabled
    {
        floor_schedule = floor_schedule
            .with_local_test_activation(EpochId(0), |r| {
                r.key_rotation = xcr_consensus::KeyRotationRules::DEPLOYMENT;
            })
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }
    let mut ledger = PersistentLedger::open_with_disk_state(
        &wal_path,
        cfg.data_dir.join("disk_state"),
        xcr_wal_store::DiskStateStoreConfig::default(),
    )?;
    // `C-C01`: Keep cold account eviction DISABLED by default so consensus `state_merkle_root()`
    // can never fork across nodes at >250,000 accounts.
    ledger.set_cold_eviction_enabled(false);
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
    let live_stealth_utxos = ledger
        .stealth_utxos
        .values()
        .filter(|a| !a.is_zero())
        .count() as u64;
    let (mut stealth_memos, stealth_memos_order, stealth_memos_disk_index) =
        load_stealth_memos_bounded_with_live_cap(
            &cfg.data_dir,
            MAX_HOT_STEALTH_CACHE,
            Some(live_stealth_utxos),
            |addr| ledger.stealth_utxos.get(addr).is_some_and(|a| !a.is_zero()),
        );
    let (mut stealth_v3_meta, stealth_v3_meta_order, stealth_v3_meta_disk_index) =
        load_stealth_v3_meta_bounded_with_live_cap(
            &cfg.data_dir,
            MAX_STEALTH_V3_META_ENTRIES,
            Some(
                live_stealth_utxos.saturating_mul(
                    xcr_state::disk_formats::MAX_STEALTH_CANDIDATES_PER_UTXO as u64,
                ),
            ),
            |addr| ledger.stealth_utxos.get(addr).is_some_and(|a| !a.is_zero()),
        );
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
    // [NODE-H1]: Whenever the public P2P/RPC socket binds a wildcard (`0.0.0.0`/`[::]`) or
    // non-loopback address, bind a dedicated loopback-only UDP admin socket so all privileged
    // admin RPCs (`ShutdownDaemon`, `UnlockGenesisWithHeaders`, `SeedNodeReleaseChunk`,
    // `SubmitLocalityBridgeCommit`) work on cloud/public validators while remaining strictly
    // isolated to loopback!
    let (admin_endpoint, admin_bind) = if endpoint.is_local_loopback_only() {
        (None, actual_bind)
    } else {
        let mut ep = match std::env::var("XCR_ADMIN_BIND") {
            Ok(raw) if !raw.trim().is_empty() => {
                let parsed: SocketAddr = raw.trim().parse().map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid XCR_ADMIN_BIND '{raw}': {e}"),
                    )
                })?;
                if !parsed.ip().is_loopback() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("XCR_ADMIN_BIND must be a loopback address (got {parsed})"),
                    ));
                }
                DatagramEndpoint::bind(parsed, 0x7270_0002, Duration::from_millis(1))?
            }
            _ => DatagramEndpoint::bind_loopback(0x7270_0002, Duration::from_millis(1))?,
        };
        ep.spawn_receive_thread()?;
        let bound = ep.local_addr();
        xcr_secrets::write_owner_only_file(
            &cfg.data_dir.join(ADMIN_PORT_FILE),
            bound.port().to_string().as_bytes(),
        )?;
        crate::logging::log_event(
            crate::logging::LogLevel::Info,
            "admin",
            &format!("dedicated loopback admin RPC socket bound at {bound}"),
        );
        (Some(ep), bound)
    };
    let alt_transports =
        AltTransportManager::load_for_node(&cfg.data_dir, local_address, actual_bind)?;
    // [14 H-01]: Manage per-launch admin cookie, `bound_port.txt` (pointing to the loopback admin
    // port), and per-user runtime port registration through `AdminCookieGuard` RAII lifecycle.
    let (admin_cookie_guard, reg_res) =
        xcr_secrets::AdminCookieGuard::launch(cfg.data_dir.clone(), admin_bind.port())?;
    if let Err(e) = reg_res {
        crate::logging::log_event(
            crate::logging::LogLevel::Warn,
            "admin",
            &format!(
                "note: no per-user copy of the admin cookie ({e}); local commands need --admin-cookie {}",
                cfg.data_dir.join(xcr_secrets::ADMIN_COOKIE_FILE).display()
            ),
        );
    }

    let require_public_ips = cfg.network != NetworkProfile::LocalDevnet;
    let dht = KademliaRoutingTable::new(local_address).with_require_public_ips(require_public_ips);
    let nat_detector = NatDetector::new(actual_bind);
    let mut pending_handshakes: BTreeMap<SocketAddr, (InitiatorHandshake, Instant)> =
        BTreeMap::new();
    // Handshakes are for this network and run only, and both sides sign that.
    let inbound_handshakes = InboundHandshakes::new(handshake_network_id(
        cfg.network.chain_id(),
        operational_pins.network_run(cfg.network),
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
    let mut pinned_reward_policy: Option<(PublicKey, u64)> = None;
    let local_reward_pk = resolve_epoch_reward_pubkey_pinned(
        &cfg.data_dir,
        active_epoch,
        &ledger,
        &fallback_node_pubkey,
        &mut pinned_reward_policy,
    )?;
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
            operational_pins.verify_mainnet_bitcoin_chain(current_unix_secs(), &proof)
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
        let poll_pins = operational_pins.clone();
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if current_unix_secs() >= MAINNET_GENESIS_UNIX
                    && let Some(proof) = crate::btc_genesis_fetch::try_fetch_mainnet_bitcoin_genesis_chain_with_expected_crossing(
                        poll_pins.mainnet_btc_genesis_crossing.as_ref(),
                    )
                {
                    // [11 HIGH-09] / `C-C05`: Only deliver proofs that verify locally against the
                    // canonical Mainnet checkpoint + `xcr-core` operational crossing pin.
                    if poll_pins
                        .verify_mainnet_bitcoin_chain(current_unix_secs(), &proof)
                        .is_ok()
                        && tx.send(proof).is_err()
                    {
                        break;
                    }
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
            operational_pins.network_run(cfg.network),
            local_address,
            identity.static_pub(),
        )
        .ok()
    } else {
        None
    };

    let (last_seal_time_unix, last_seal_shares) = load_last_seal_shares(&cfg.data_dir);
    let last_epoch_difficulty_q8 = ledger.last_epoch_difficulty_q8_opt();
    let mut share_dag =
        new_share_dag_with_history(&rules, active_epoch, active_epoch_seed, &last_seal_shares);
    if let Some(prev_q8) = last_epoch_difficulty_q8 {
        let bounded = xcr_epoch_kernel::derive_epoch_difficulty_bounded_q8(
            rules.rules_at(active_epoch),
            Some(prev_q8),
            &last_seal_shares,
        );
        share_dag.set_baseline_difficulty_q8(bounded);
    }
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
            .map_err(|e| io::Error::other(format!("invalid local genesis share: {e:?}")))?;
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
                        .cloned()
                        .or_else(|| seal_chain.get_bundle(&member))
                    {
                        certified.attach_key_bundle(&bundle);
                    }
                }
                committee = Some(certified);
                share_dag = new_share_dag_with_history(
                    &rules,
                    active_epoch,
                    active_epoch_seed,
                    &last_seal_shares,
                );
                if let Some(prev_q8) = last_epoch_difficulty_q8 {
                    let bounded = xcr_epoch_kernel::derive_epoch_difficulty_bounded_q8(
                        rules.rules_at(active_epoch),
                        Some(prev_q8),
                        &last_seal_shares,
                    );
                    share_dag.set_baseline_difficulty_q8(bounded);
                }
                if let Some((saved_min, saved_base)) =
                    super::compute::load_epoch_admission_floor_from(&cfg.data_dir, active_epoch)
                {
                    share_dag.set_baseline_difficulty_q8(saved_base);
                    share_dag.set_min_difficulty_q8(saved_min);
                }
            }
            _ => {
                crate::logging::log_event(
                    crate::logging::LogLevel::Warn,
                    "seal",
                    &format!(
                        "no certified record of the seal that opened epoch {}: syncing the \
                     network's state",
                        active_epoch.0
                    ),
                );
                committee = None;
            }
        }
    }
    if let Some((saved_min, saved_base)) =
        super::compute::load_epoch_admission_floor_from(&cfg.data_dir, active_epoch)
    {
        share_dag.set_baseline_difficulty_q8(saved_base);
        share_dag.set_min_difficulty_q8(saved_min);
    }
    let saved_epoch_state: Option<EpochStateSnapshot> = None;
    let epoch_state_writer = EpochStateWriter::spawn(cfg.data_dir.clone())?;
    let rules_now = rules.rules_at(active_epoch);
    // [C-24]: Derive initial `fee_rooms` strictly from canonical persisted `ledger.lane_fee_market`
    // (or rule defaults before Epoch 0 seals) so restarted and synced nodes share identical floors.
    let fee_rooms = match ledger.lane_fee_market {
        Some(stored) => {
            let mut market = stored.to_lane_fee_market();
            market.reconfigure_for_rules(
                rules_now.min_base_fee_bits,
                rules_now.elastic_fee_rooms,
                rules_now.fast_path_lane_capacity as usize,
                rules_now.seal_lane_capacity as usize,
                rules_now.shielded_lane_capacity as usize,
            );
            market
        }
        None => xcr_primitives::LaneFeeMarket::new_with_capacities(
            rules_now.min_base_fee_bits,
            rules_now.elastic_fee_rooms,
            rules_now.fast_path_lane_capacity as usize,
            rules_now.seal_lane_capacity as usize,
            rules_now.shielded_lane_capacity as usize,
        ),
    };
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
    // Key bundles don't change the state root (they hash to stored commitments), so their count
    // is part of the snapshot key.
    // Ids start at a random point, so a joiner can't mistake a restarted peer's new
    // snapshot for the one it was paging through.
    let sync_snapshots: SyncSnapshotCache<SyncSnapshotKey, SyncPages> = SyncSnapshotCache::new(
        u64::from_le_bytes(xcr_crypto::os_random_32()[..8].try_into().unwrap_or([1; 8])),
    );
    let chain = cfg.network.chain_domain();
    let bp_pool = CryptoVerifyPool::new(chain);
    // Payments whose signature and Bulletproof have both been checked, keyed by id together
    // with the exact commitment and signature bytes.
    let verified_cache: BTreeMap<Hash32, ([u8; 32], Hash32)> = BTreeMap::new();
    let in_flight_peer_votes: BTreeMap<Hash32, Vec<(SocketAddr, u64)>> = BTreeMap::new();
    let in_flight_client_txs: BTreeSet<Hash32> = BTreeSet::new();
    let pool_book = PoolSpendBook::open(&cfg.data_dir)?;
    let mut commit_tracker = CommitTracker::open(&cfg.data_dir)?;
    let retained_epochs = seal_chain.retained_epochs();
    let seed_start = retained_epochs.len().saturating_sub(EPOCH_TIMES_KEPT);
    for &ep in &retained_epochs[seed_start..] {
        if let Some(link) = seal_chain.get(EpochId(ep)) {
            commit_tracker.note_epoch_opened(EpochId(ep.saturating_add(1)), link.header.time_unix);
        }
    }
    commit_tracker.note_epoch_opened(active_epoch, last_seal_time_unix);
    let contract_ops = contract_ops::ContractOps::open_for_epoch(&cfg.data_dir, active_epoch)?;
    let mut handshake_counter = 1u64;
    let last_maintenance = Instant::now() - Duration::from_secs(1);
    let last_wal_flush = Instant::now();
    let last_anti_entropy = Instant::now();
    let last_peer_gossip = Instant::now() - Duration::from_secs(1);

    // Mainnet trusts a pinned launch key. Without one its updater refuses every release,
    // with no unsigned fallback (docs/UPGRADES.md §11). Wire BFT-certified `PreSunsetAnchor` /
    // sealed `ReleaseAuthorityCheckpoint` from `seal_chain` so Year-10+ restarts retain rotated
    // release authority (`C-C04`, `RB3-HIGH-05`).
    let release_authority = crate::self_update::release_authority_for_network(cfg.network)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut swarm_updater = match release_authority {
        Some(authority) => open_swarm_updater_with_seal_chain(
            &cfg.data_dir,
            local_address,
            cfg.network,
            &chain,
            &seal_chain,
            &validator_bundles,
            authority,
        ),
        None => {
            crate::logging::log_event(
                crate::logging::LogLevel::Warn,
                "self-update",
                "WARNING: this Mainnet build has no pinned release authority. \
                 Automatic updates are OFF and every release is refused. Pin the launch key \
                 and ship a build that contains it (docs/KEY_CEREMONY.md).",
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
    crate::logging::log_event(
        crate::logging::LogLevel::Info,
        "upgrade",
        &format!(
            "protocol version {} at epoch {} (this release knows up to {}); scheduled: {}",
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
        ),
    );

    // Anchors first, so they are the first handshakes in flight; then everyone else.
    let anchor_addrs = anchors.addrs();
    for &anchor in &anchor_addrs {
        endpoint.set_peer_protected(anchor, true);
    }
    let mut pending_handshakes_v4: BTreeMap<SocketAddr, PendingHandshakeV4> = BTreeMap::new();
    let dial_order = anchor_addrs
        .iter()
        .chain(known_targets.iter().filter(|addr| !anchors.contains(addr)));
    for &seed_addr in dial_order {
        if prefer_handshake_v4 {
            initiate_handshake_v4(
                &mut endpoint,
                &agile_identity,
                inbound_handshakes.network_id(),
                seed_addr,
                &mut pending_handshakes_v4,
                &mut handshake_counter,
            )?;
        } else {
            initiate_handshake(
                &mut endpoint,
                &identity,
                inbound_handshakes.network_id(),
                seed_addr,
                &mut pending_handshakes,
                &mut handshake_counter,
            )?;
        }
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
    let mut stealth_log = stealth_store::StealthIndexedLog::open(&cfg.data_dir, active_epoch)?;
    stealth_log.set_sidecar_disk_indices(stealth_memos_disk_index, stealth_v3_meta_disk_index);
    let recursive_checkpoint_prover = RecursiveCheckpointProver::spawn(checkpoint_rpo_seed)?;
    let recursive_checkpoint_verifier = durability_engine::RecursiveCheckpointVerifier::spawn()?;
    let peer_admission = new_peer_admission_table(&cfg.seed_peers);
    let shard_controller = xcr_consensus::sharding::ShardSplitController::new(
        0,
        xcr_consensus::sharding::DEFAULT_SHARD_SPLIT_SUSTAINED_EPOCHS,
    );
    // `C-C03`: Keep `active_shard_id = 0` deterministically until persisted consensus shard
    // topology & partitioned committees/DAGs ship.
    let active_shard_id = 0u16;
    let allow_loopback_relay = cfg.network == NetworkProfile::LocalDevnet;
    let executor = xcr_ledger_executor::LedgerExecutor::new(chain, cfg.network).with_shard(0);
    let commit_reveal_pool = xcr_consensus::CommitRevealOrderPool::default();
    let omr_hints_dir = cfg
        .data_dir
        .join(settlement_coordinator::OMR_HINTS_DIR_NAME);
    // Clean any unindexed compressed OMR hint files left from a prior process boot (`RB1-C1`).
    let _ = fs::remove_dir_all(&omr_hints_dir);
    let omr_worker = settlement_coordinator::BackgroundOmrWorker::spawn()?;
    // [LO-09]: Derive per-node, per-boot private OMR digest entropy from `local_address` + OS
    // CSPRNG instead of public `genesis_hash`!
    let mut omr_seed_in = [0u8; 64];
    omr_seed_in[..32].copy_from_slice(local_address.as_bytes());
    omr_seed_in[32..].copy_from_slice(&xcr_crypto::os_random_32());
    let omr_node_seed = xcr_crypto::sha3_256(&omr_seed_in);
    let trusted_rpo_committee_roots =
        durability_engine::load_trusted_rpo_roots(seal_chain.seg_dir());
    let mut node = NodeState {
        config: NodeRuntimeConfig {
            cfg,
            chain,
            rules,
            boot_instant,
            auto_cutover_to_mainnet,
            max_hot_accounts,
            operational_pins,
        },
        identity: NodeIdentityState {
            identity,
            agile_identity,
            prefer_handshake_v4,
            local_address,
            fallback_node_pubkey,
            local_reward_pk,
            local_val_pk,
            pinned_reward_policy,
            last_reward_policy_check: Instant::now(),
        },
        durability: NodeDurabilityEngine {
            ledger,
            seal_chain,
            epoch_state_writer,
            saved_epoch_state,
            seal_snapshots,
            seal_snapshot_writer,
            sync_snapshots,
            stealth_announcements,
            stealth_hot_order,
            stealth_log,
            stealth_compactor: stealth_store::StealthSidecarCompactor::default(),
            stealth_dir_order,
            stealth_directory,
            stealth_disk_dirty: false,
            stealth_extra_candidates,
            stealth_id_requests,
            stealth_memos,
            stealth_memos_order,
            stealth_memos_max_hot: MAX_HOT_STEALTH_CACHE,
            stealth_v3_meta,
            stealth_v3_meta_order,
            stealth_v3_meta_max_hot: MAX_STEALTH_V3_META_ENTRIES,
            pending_stealth_gossip: VecDeque::new(),
            last_stealth_flush: Instant::now(),
            last_wal_flush,
            pending_durable_receipts: Vec::new(),
            recursive_checkpoint_prover,
            recursive_checkpoint_verifier,
            trusted_rpo_committee_roots,
            pending_wal_compaction: false,
        },
        peers: PeerFabric {
            actual_bind,
            admin_endpoint,
            admin_bind,
            admin_cookie_guard,
            active_rpc_target: RpcReplyTarget::UnauthenticatedUdp,
            admin_rpc_clients: BTreeMap::new(),
            alt_transports,
            endpoint,
            sessions,
            inbound_handshakes,
            pending_handshakes,
            pending_handshakes_v4,
            v4_responder_auth_cache: BTreeMap::new(),
            v4_validator_addrs: BTreeMap::new(),
            peer_alt_sockets: BTreeMap::new(),
            verified_v4_bindings: BTreeMap::new(),
            handshake_counter,
            peer_admission,
            peers_seen,
            dht,
            kademlia_driver: {
                let mut driver = xcr_p2p::KademliaQueryDriver::new(Some(local_address))
                    .with_require_public_ips(require_public_ips);
                driver.set_current_epoch(active_epoch);
                driver
            },
            endpoint_store: {
                let mut store =
                    xcr_p2p::PeerEndpointStore::new().with_require_public_ips(require_public_ips);
                store.set_current_epoch(active_epoch);
                store
            },
            endpoint_publish_seq: 0,
            last_endpoint_publish: None,
            last_kademlia_prune: None,
            kademlia_bucket_refreshed: [None; 256],
            last_committee_lookup: Instant::now() - Duration::from_secs(10),
            hole_punch_relay: {
                let mut relay = xcr_p2p::HolePunchRelay::new();
                if allow_loopback_relay {
                    relay.set_allow_loopback(true);
                }
                relay
            },
            nat_detector,
            lan_beacon,
            dial_cursor: 0,
            dial_failures: BTreeMap::new(),
            cookie_requested_at: BTreeMap::new(),
            pending_dial_rpcs: VecDeque::new(),
            eclipse_pool: xcr_p2p::EclipseSafeCandidatePool::new(),
            hello_backoff: BTreeMap::new(),
            saved_peers: Vec::new(),
            anchors,
            known_targets,
            rehandshake_at: BTreeMap::new(),
            bundle_sent_to,
            gossip_outbox,
            sketch_tracker: xcr_p2p::GossipSketchTracker::for_node(&local_address),
            inbound_sketch_limits: BTreeMap::new(),
            private_relay: dandelion_relay::PrivateRelay::new(),
            pending_hole_punch_plans: BTreeMap::new(),
            hole_punch_rendezvous_limits: BTreeMap::new(),
            rpc_rate_limiter: RpcRateLimiter::default(),
            p2p_request_budget: P2pRequestBudget::default(),
            last_peer_gossip,
            last_peer_sweep,
            last_rekey_sweep: last_peer_sweep,
            last_anti_entropy,
            last_maintenance,
            last_peer_discovery_refresh: initial_last_peer_discovery,
            peer_discovery_rx: None,
            peer_discovery_in_flight: Arc::new(AtomicBool::new(false)),
            last_upgrade_warning: None,
            release_announce_limits: BTreeMap::new(),
            da_sample_limits: BTreeMap::new(),
            wan_sync,
            awaiting_initial_sync,
            initial_sync_not_newer_peers: BTreeSet::new(),
            failed_sync_peers,
            reconcile_peer_cursor: 0,
            forwarded_vote_requests: BTreeMap::new(),
            relayed_vote_origins: BTreeMap::new(),
            genesis_proof_served: BTreeMap::new(),
            genesis_proof_asked: (Instant::now(), 0),
            pending_recursive_checkpoint_reqs: BTreeMap::new(),
            recursive_checkpoint_peer_cursor: 0,
            telemetry_flow: local_telemetry::LocalFlowTracker::default(),
            last_telemetry_publish: None,
            telemetry_published: false,
        },
        consensus: ConsensusCoordinator {
            active_epoch,
            active_epoch_seed,
            epoch0_seed,
            epoch_started_at,
            epoch_start_tx_count,
            committee,
            committee_history,
            validator_bundles,
            endurance_pool,
            consensus_clock,
            seal,
            handovers: handovers::HandoverGossip::default(),
            bft_dag,
            share_dag,
            share_meta,
            last_seal_shares,
            last_epoch_difficulty_q8,
            epoch_admission_persisted: None,
            epoch_admission_loaded: None,
            observed_active_epoch_voting: None,
            has_mined_current_epoch,
            main_loop_mine_epoch: active_epoch,
            main_loop_mine_nonce: active_epoch.0.wrapping_mul(131).wrapping_add(1),
            bg_ponc_pool,
            bg_gpu_zk_pool,
            verified_shares_cache: HashMap::new(),
            in_flight_ponc_shares: BTreeSet::new(),
            verified_seal_cache: BTreeMap::new(),
            zk_batch_proofs: BTreeMap::new(),
            in_flight_zk_fold_proofs: BTreeSet::new(),
            da_cell_samples: BTreeMap::new(),
            relay_book,
            shard_controller,
            active_shard_id,
            standby_locked,
            beacon_file,
            genesis_headers_file,
            genesis_proof,
            btc_proof_rx,
            btc_poll_stop,
            btc_genesis_unlock_unix,
        },
        settlement: SettlementCoordinator {
            executor,
            commit_reveal_pool,
            pending_seal_sidecars: settlement_coordinator::PendingSealSidecars::default(),
            fee_rooms,
            unsettled_fee_bits,
            contract_ops,
            sealed_stealth: None,
            reserved_seal_accounts: None,
            last_reserve_request: None,
            commit_tracker,
            payment_guards,
            non_equivocation_locks,
            bp_pool,
            stark_pool: PoolStarkVerifierPool::new(),
            verified_cache,
            in_flight_client_txs,
            in_flight_peer_votes,
            in_flight_pool_spends: BTreeMap::new(),
            in_flight_sender_nonces: BTreeSet::new(),
            next_vote_req_id,
            pending_votes,
            pending_pool_votes: BTreeMap::new(),
            pool_bad_proof_sources: BTreeMap::new(),
            pool_book,
            vote_cache,
            vote_reissue_guard: BTreeMap::new(),
            vote_queue,
            vote_queue_since,
            reconcile_retry_cursor: 0,
            reconcile_sends_last_tick: 0,
            omr_hints: BTreeMap::new(),
            omr_hint_order: VecDeque::new(),
            omr_hints_dir,
            omr_hints_disk_bytes: 0,
            omr_hints_disk_cap_bytes: settlement_coordinator::MAX_OMR_HINTS_DISK_BYTES,
            omr_hints_inline_ram_bytes: 0,
            omr_hints_ram_cap_bytes: settlement_coordinator::MAX_OMR_HINTS_RAM_BYTES,
            omr_in_flight_validations: BTreeMap::new(),
            omr_hint_uploads: BTreeMap::new(),
            omr_chunked_digests: BTreeMap::new(),
            omr_node_seed,
            omr_pool_items: Vec::new(),
            omr_synced_pool_note_idx: 0,
            omr_submit_rate: BTreeMap::new(),
            omr_fetch_rate: BTreeMap::new(),
            omr_fetch_global_rate: None,
            omr_worker,
        },
        updater: UpdaterState {
            swarm_updater,
            last_self_update_error: None,
        },
    };
    node.restore_payment_guards();
    Ok(node)
}

/// Opens [`crate::self_update::NodeSwarmUpdater`] anchored to any BFT-certified
/// [`xcr_wire_protocol::release_wire::PreSunsetAnchor`] or finalized sealed
/// [`xcr_wire_protocol::release_wire::ReleaseAuthorityCheckpoint`] present in `seal_chain`
/// (`C-C04`, `RB3-HIGH-05`), ensuring Year-10+ restarts retain rotated release authority while
/// failing closed whenever no certified on-chain anchor exists.
pub(super) fn open_swarm_updater_with_seal_chain(
    data_dir: &Path,
    local_address: Address,
    network: NetworkProfile,
    chain: &ChainDomain,
    seal_chain: &seal_chain_store::SealChainStore,
    validator_bundles: &BTreeMap<Address, HybridKeyBundle>,
    authority: xcr_wire_protocol::release_wire::ReleaseAuthority,
) -> crate::self_update::NodeSwarmUpdater {
    let mode = crate::self_update::current_node_auto_update_mode();
    // 1. If `<data_dir>/releases/authority_chain.txt` starts with a pruned
    //    `ReleaseAuthorityCheckpoint`, verify it against its finalized on-chain `XCRC` seal link.
    let chain_path = data_dir.join("releases").join("authority_chain.txt");
    if let Ok(text) = fs::read_to_string(&chain_path)
        && let Some(first) = text.split("---\n").next()
        && let Some(ck) =
            xcr_wire_protocol::release_wire::ReleaseAuthorityCheckpoint::from_text(first)
        && ck.compacted_rotations > 0
        && ck.proof_rotations.is_empty()
        && let Some((seal_header, seal_cert, comm)) =
            seal_chain.find_sealed_authority_checkpoint(validator_bundles, &ck.checkpoint_digest())
        && let Ok(updater) = crate::self_update::NodeSwarmUpdater::open_with_sealed_checkpoint(
            data_dir.to_path_buf(),
            local_address,
            mode,
            authority,
            &seal_header,
            &seal_cert,
            chain,
            &comm,
        )
    {
        return updater.with_network(network);
    }
    // 2. Otherwise supply any BFT-certified pre-sunset `PreSunsetAnchor` (`XCRP`) from `seal_chain`
    //    so Year-10+ restarts verify persisted founder -> M1 rotations cleanly.
    let pre_sunset_anchor = seal_chain.find_pre_sunset_anchor(validator_bundles);
    crate::self_update::NodeSwarmUpdater::open_with_pre_sunset_anchor(
        data_dir.to_path_buf(),
        local_address,
        mode,
        authority,
        pre_sunset_anchor
            .as_ref()
            .map(|(anchor, comm)| (anchor, chain, comm)),
    )
    .with_network(network)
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
