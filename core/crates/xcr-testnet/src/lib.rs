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

#![forbid(unsafe_code)]
// Local multi-node integration-test harness only (zero runtime dependents). Test harness helpers
// intentionally panic/expect when simulated nodes fail to start or violate test assertions.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Network tests (`docs/TESTING.md` §3): a small private network of real node processes on
//! one machine, driven through the same interfaces a wallet and a peer use.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[SAFE-LOCAL]`: Local multi-node integration-test harness only; safe to evolve locally
//!   without affecting Mainnet consensus, wire formats, or stored custody files.
//!
//! [`Testnet::start`] builds the `xcr-testnet-node` binary if needed (or uses `XCR_TESTNET_NODE_BIN`,
//! such as `xcr-console`) and starts 7 nodes (up to 20) on
//! the loopback address, each with its own data folder and port, on the development network's
//! profile with short epochs. The nodes reach each other only through a [`Relay`], so a test can
//! add latency, jitter and packet loss ([`Testnet::set_conditions`]) and split the network into
//! sides and join it again ([`Testnet::partition`], [`Testnet::heal`]). Wallet requests go to
//! each node's own port, as a wallet's do.
//!
//! The nodes take their time from the operating system's clock and have no setting to change
//! it, so the harness cannot skew or speed up a node's clock.
//!
//! One network runs at a time in a test process: [`Testnet::start`] waits for the one before it
//! to be dropped, so a test binary never runs more nodes than one network's.
//!
//! When a test fails, the network's folder (data folders and one log per node) is kept and its
//! path printed; when it passes, the folder is removed.

pub mod chaos_soak;
pub mod network_impairment;

pub use network_impairment::{LinkConditions, Relay, RelayCounts};

mod release_probe;
pub use release_probe::release_probe;

use std::env;
use std::fs::{self, OpenOptions};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use xcr_consensus::NetworkProfile;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_primitives::{Address, Amount, DEFAULT_ACCOUNT_DAILY_LIMIT, EpochId, Hash32};
use xcr_wallet::WalletFile;

/// The network every test network runs: the development network's profile.
pub const NETWORK: NetworkProfile = NetworkProfile::LocalDevnet;
/// Nodes in a network unless a test asks for another number.
pub const DEFAULT_NODES: usize = 7;
/// Most nodes in one network.
pub const MAX_NODES: usize = 20;

/// How long a node may take to start.
const START_TIMEOUT: Duration = Duration::from_secs(60);
/// How long one status request may take.
const RPC_TIMEOUT: Duration = Duration::from_secs(2);
/// How often waits look again.
const POLL: Duration = Duration::from_millis(50);

/// One network at a time per test process.
static ONE_NETWORK: Mutex<()> = Mutex::new(());
/// Numbers the networks of one process, for their folder names.
static NETWORKS_STARTED: AtomicU32 = AtomicU32::new(0);

/// How a network is set up.
#[derive(Clone, Debug)]
pub struct Config {
    /// A short name for the network's folder.
    pub name: String,
    /// How many nodes (1 to [`MAX_NODES`]).
    pub nodes: usize,
    /// How long each epoch runs (`--epoch-ms`).
    pub epoch_ms: u64,
    /// Distinct miners Epoch 0's seal needs (`--min-quorum-peers`).
    pub min_quorum_peers: usize,
    /// How many nodes start together and seal Epoch 0 (at least one); the rest start once
    /// they have. [`Config::new`] starts [`Config::min_quorum_peers`] of them.
    pub founders: usize,
    /// Groups the network is split into from the moment it starts, as for
    /// [`Testnet::partition`]; empty for none. The split lasts until [`Testnet::heal`].
    pub split_at_start: Vec<Vec<usize>>,
    /// Local-devnet only: nodes stay in genesis standby until `genesis_headers.bin` holds the
    /// rehearsal Bitcoin header chain. Ignored by every other test.
    pub rehearse_genesis_standby: bool,
    /// Local-devnet only: activates `ProtocolRules::edge_relay_rewards` via `XCR_DEVNET_EDGE_RELAY=1`
    /// (`CLAIM-MINE-02`). Defaults to `false` (preserving genesis defaults).
    pub edge_relay_rewards: bool,
    /// Optional Handshake V4 scheme (`XCR_NODE_HANDSHAKE_SCHEME`, e.g. `"slh-dsa-256s"`,
    /// `"hybrid-mldsa87"`, `"slh-dsa"`, `"hybrid65"`) passed to every spawned node process.
    pub handshake_scheme: Option<String>,
}

impl Config {
    /// `nodes` nodes, two-second epochs, and three miners for Epoch 0.
    pub fn new(name: &str, nodes: usize) -> Self {
        Self {
            name: name.to_owned(),
            nodes,
            epoch_ms: 2_000,
            min_quorum_peers: 3.min(nodes),
            founders: 3.min(nodes),
            split_at_start: Vec::new(),
            rehearse_genesis_standby: false,
            edge_relay_rewards: false,
            handshake_scheme: None,
        }
    }

    /// Opts into `ProtocolRules::edge_relay_rewards` on local-devnet nodes.
    pub fn with_edge_relay_rewards(mut self, enabled: bool) -> Self {
        self.edge_relay_rewards = enabled;
        self
    }

    /// Configures `XCR_NODE_HANDSHAKE_SCHEME` on every spawned node process (e.g. `"slh-dsa-256s"`).
    pub fn with_handshake_scheme(mut self, scheme: impl Into<String>) -> Self {
        self.handshake_scheme = Some(scheme.into());
        self
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::new("network", DEFAULT_NODES)
    }
}

/// What a node reports about itself (`GetStatus`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeStatus {
    /// The epoch the node is in: the number of epochs it has seen sealed.
    pub epoch: EpochId,
    pub circulating_supply: Amount,
    pub total_burned: Amount,
    pub finalized_tx_count: u64,
    pub state_root: Hash32,
    /// The node's peer identity.
    pub validator: Address,
}

/// An Account the harness opened, with the seed its key is made from.
#[derive(Clone, Copy)]
pub struct Account {
    /// The seed of the Account's key (`xcr_contracts::keys::account_keypair`), already for
    /// [`NETWORK`].
    pub seed: [u8; 32],
    pub address: Address,
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account")
            .field("seed", &"<redacted>")
            .field("address", &self.address)
            .finish()
    }
}

struct NodeProcess {
    port: u16,
    seeds: Vec<SocketAddr>,
    child: Option<Child>,
    /// How many times it has been started: each start adds one `READY` line to its log.
    starts: usize,
}

/// A running test network. Dropping it stops every node.
pub struct Testnet {
    config: Config,
    base: PathBuf,
    binary: PathBuf,
    relay: Relay,
    nodes: Vec<NodeProcess>,
    _one_at_a_time: MutexGuard<'static, ()>,
}

/// Waits until `check` returns `Some`, and returns it; panics with `what` after `timeout`.
pub fn wait_for<T>(what: &str, timeout: Duration, mut check: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(found) = check() {
            return found;
        }
        assert!(
            Instant::now() < deadline,
            "timed out after {timeout:?}: {what}"
        );
        thread::sleep(POLL);
    }
}

/// A stealth address someone could spend from, made from `tag`: somewhere to send a payment.
pub fn recipient(tag: &str) -> String {
    let seed = xcr_crypto::domain_hash("XCR.TESTNET.RECIPIENT.V1", &[tag.as_bytes()]).0;
    xcr_crypto::StealthKeypair::from_seed(&seed)
        .meta_address()
        .to_uri()
}

static OVERRIDE_BINARY: OnceLock<PathBuf> = OnceLock::new();

/// Pins the `xcr-testnet-node` executable path for this process without mutating environment
/// variables, so `xcr-testnet-node --chaos-launch-soak` can spawn child `peer` processes directly
/// from its own `current_exe()` under `#![forbid(unsafe_code)]`.
pub fn set_node_binary(path: PathBuf) {
    let _ = OVERRIDE_BINARY.set(path);
}

/// The `xcr-testnet-node` binary of this build, built first if it is missing or out of date.
///
/// `XCR_TESTNET_NODE_BIN` names a binary to use instead (for example `xcr-console`). Otherwise Cargo builds
/// `xcr-testnet-node` in
/// the profile this test was built in (release when debug assertions are off), and says where it put the binary; when it is up to date
/// that takes a moment. The path is taken from Cargo's own report rather than worked out from
/// where this test runs, because newer Cargo versions run tests from a separate build folder.
pub fn node_binary() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        if let Some(bin) = OVERRIDE_BINARY.get() {
            return bin.clone();
        }
        if let Some(bin) = env::var_os("XCR_TESTNET_NODE_BIN") {
            return PathBuf::from(bin);
        }
        if let Some(bin) = env::var_os("CARGO_BIN_EXE_xcr-testnet-node") {
            let path = PathBuf::from(bin);
            if path.is_file() {
                return path;
            }
        }
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut build = Command::new(cargo);
        build.current_dir(&workspace).args([
            "build",
            "--quiet",
            "--message-format=json",
            "-p",
            "xcr-testnet",
            "--bin",
            "xcr-testnet-node",
        ]);
        if !cfg!(debug_assertions) {
            build.arg("--release");
        }
        build.stderr(Stdio::inherit());
        let out = build.output().expect("run cargo to build xcr-testnet-node");
        assert!(out.status.success(), "building xcr-testnet-node failed");
        let report = String::from_utf8_lossy(&out.stdout);
        report
            .lines()
            .filter(|line| line.contains("\"reason\":\"compiler-artifact\""))
            .filter_map(executable_in)
            .find(|path| {
                path.file_stem()
                    .is_some_and(|stem| stem == "xcr-testnet-node")
            })
            .expect("cargo reported where it built xcr-testnet-node")
    })
}

/// The `"executable"` path in one line of Cargo's JSON build report, if it has one.
fn executable_in(line: &str) -> Option<PathBuf> {
    const KEY: &str = "\"executable\":\"";
    let start = line.find(KEY)? + KEY.len();
    let mut path = String::new();
    let mut chars = line[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(PathBuf::from(path)),
            '\\' => path.push(chars.next()?),
            c => path.push(c),
        }
    }
    None
}

/// A loopback UDP port nobody is using now.
fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .and_then(|s| s.local_addr())
        .expect("a free loopback port")
        .port()
}

impl Testnet {
    /// Starts a network as `config` says and waits until every node has started. The first
    /// [`Config::founders`] nodes start together and seal Epoch 0; the others start once they
    /// have, and catch up. Every node but node 0 is given node 0 and the node before it as
    /// seeds, and finds the rest itself.
    pub fn start(config: Config) -> Self {
        assert!(
            (1..=MAX_NODES).contains(&config.nodes),
            "a test network has 1 to {MAX_NODES} nodes"
        );
        let one_at_a_time = ONE_NETWORK.lock().unwrap_or_else(|e| e.into_inner());
        xcr_wallet::set_cli_network(NETWORK);
        let binary = node_binary().to_path_buf();
        let base = env::temp_dir().join(format!(
            "xcr-testnet-{}-{}-{}",
            std::process::id(),
            NETWORKS_STARTED.fetch_add(1, Ordering::Relaxed),
            config.name
        ));
        let _ = fs::remove_dir_all(&base);
        xcr_secrets::create_owner_only_dir(&base).expect("create owner-only testnet base folder");
        fs::create_dir_all(base.join("logs")).expect("create the network's logs folder");
        let relay = Relay::start(config.nodes).expect("start the relay");
        let mut net = Self {
            nodes: Vec::with_capacity(config.nodes),
            config,
            base,
            binary,
            relay,
            _one_at_a_time: one_at_a_time,
        };
        // The genesis miners start together and seal Epoch 0; the rest join the network they
        // made, as nodes join a running network.
        if !net.config.split_at_start.is_empty() {
            let groups: Vec<&[usize]> = net
                .config
                .split_at_start
                .iter()
                .map(Vec::as_slice)
                .collect();
            net.relay.partition(&groups);
        }
        let founders = net.config.founders.clamp(1, net.config.nodes);
        if net.config.rehearse_genesis_standby {
            // Standby nodes do not seal Epoch 0 until the rehearsal header chain is installed.
            net.add_nodes(0..net.config.nodes);
            return net;
        }
        net.add_nodes(0..founders);
        let first: Vec<usize> = (0..founders).collect();
        net.wait_for_epoch(&first, 1, START_TIMEOUT);
        net.add_nodes(founders..net.config.nodes);
        net
    }

    /// Starts nodes `range` (the next ones) together and waits until each is ready. Every
    /// node but node 0 is given node 0 and the node before it as seeds.
    fn add_nodes(&mut self, range: std::ops::Range<usize>) {
        for i in range.clone() {
            let mut seeds = Vec::new();
            if i > 0 {
                seeds.push(self.relay.addr(0));
            }
            if i > 1 {
                seeds.push(self.relay.addr(i - 1));
            }
            self.nodes.push(NodeProcess {
                port: free_port(),
                seeds,
                child: None,
                starts: 0,
            });
            self.spawn(i);
        }
        for i in range {
            self.wait_ready(i);
        }
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Every node's index.
    pub fn all(&self) -> Vec<usize> {
        (0..self.len()).collect()
    }

    /// Node `i`'s own address: where wallets send it requests.
    pub fn addr(&self, i: usize) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.nodes[i].port))
    }

    pub fn relay(&self) -> &Relay {
        &self.relay
    }

    pub fn data_dir(&self, i: usize) -> PathBuf {
        self.base.join(format!("node-{i}"))
    }

    /// Everything node `i` has printed, over all its runs.
    pub fn log_path(&self, i: usize) -> PathBuf {
        self.base.join("logs").join(format!("node-{i}.log"))
    }

    pub fn log(&self, i: usize) -> String {
        fs::read_to_string(self.log_path(i)).unwrap_or_default()
    }

    /// Writes node `i`'s output to its log and starts it.
    fn spawn(&mut self, i: usize) {
        let node = &self.nodes[i];
        self.relay
            .set_node_address(i, SocketAddr::from(([127, 0, 0, 1], node.port)));
        let child = start_node(
            &self.binary,
            &self.config,
            node.port,
            &self.data_dir(i),
            &node.seeds,
            &self.log_path(i),
        );
        let node = &mut self.nodes[i];
        node.child = Some(child);
        node.starts += 1;
    }

    /// Starts one more node outside the network: it is not behind the relay, and knows only
    /// `seeds`. For attack tests that need a node to talk to a stranger first.
    pub fn start_lone_node(&self, name: &str, seeds: &[SocketAddr]) -> LoneNode {
        let port = free_port();
        let log = self.base.join("logs").join(format!("{name}.log"));
        let data_dir = self.base.join(name);
        let child = start_node(&self.binary, &self.config, port, &data_dir, seeds, &log);
        let mut node = LoneNode {
            child,
            addr: SocketAddr::from(([127, 0, 0, 1], port)),
            data_dir,
            log,
        };
        let deadline = Instant::now() + START_TIMEOUT;
        while !node.log().lines().any(|l| l.starts_with("READY bind=")) {
            if let Ok(Some(status)) = node.child.try_wait() {
                panic!(
                    "{name} exited before it was ready ({status}):\n{}",
                    node.log()
                );
            }
            assert!(Instant::now() < deadline, "{name} did not start");
            thread::sleep(Duration::from_millis(5));
        }
        node
    }

    /// Waits until node `i` has printed `READY` for its latest start.
    fn wait_ready(&mut self, i: usize) {
        let want = self.nodes[i].starts;
        let deadline = Instant::now() + START_TIMEOUT;
        loop {
            let ready = self
                .log(i)
                .lines()
                .filter(|l| l.starts_with("READY bind="))
                .count();
            if ready >= want {
                return;
            }
            if let Some(child) = self.nodes[i].child.as_mut()
                && let Ok(Some(status)) = child.try_wait()
            {
                panic!(
                    "node {i} exited before it was ready ({status}); its log:\n{}",
                    self.log(i)
                );
            }
            assert!(Instant::now() < deadline, "node {i} did not start");
            thread::sleep(POLL);
        }
    }

    pub fn is_running(&self, i: usize) -> bool {
        self.nodes[i].child.is_some()
    }

    /// The nodes that are running.
    pub fn running(&self) -> Vec<usize> {
        (0..self.len()).filter(|&i| self.is_running(i)).collect()
    }

    /// Stops node `i` at once, as a crash or a power cut would: it gets no chance to save
    /// anything.
    pub fn kill(&mut self, i: usize) {
        if let Some(mut child) = self.nodes[i].child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Starts node `i` again on the same port and data folder, and waits until it is ready.
    pub fn restart(&mut self, i: usize) {
        self.kill(i);
        self.spawn(i);
        self.wait_ready(i);
    }

    /// Splits the network: packets pass only between nodes in the same group. Nodes in no
    /// group form one more group together.
    pub fn partition(&self, groups: &[&[usize]]) {
        self.relay.partition(groups);
    }

    /// Joins the network again after [`Testnet::partition`].
    pub fn heal(&self) {
        self.relay.heal();
    }

    /// Sets the latency, jitter and packet loss on every link between nodes.
    pub fn set_conditions(&self, conditions: LinkConditions) {
        self.relay.set_conditions(conditions);
    }

    /// Node `i`'s status, if it answers.
    pub fn status(&self, i: usize) -> Option<NodeStatus> {
        match rpc_call(self.addr(i), &NodeRpcRequest::GetStatus, RPC_TIMEOUT) {
            Ok(NodeRpcResponse::Status {
                epoch,
                circulating_supply,
                total_burned,
                finalized_tx_count,
                state_root,
                validator_address,
            }) => Some(NodeStatus {
                epoch,
                circulating_supply,
                total_burned,
                finalized_tx_count,
                state_root,
                validator: validator_address,
            }),
            _ => None,
        }
    }

    /// The epoch node `i` is in, or `None` if it does not answer.
    pub fn epoch(&self, i: usize) -> Option<u64> {
        self.status(i).map(|s| s.epoch.0)
    }

    /// Waits until every node in `nodes` is in epoch `epoch` or later.
    pub fn wait_for_epoch(&self, nodes: &[usize], epoch: u64, timeout: Duration) {
        for &i in nodes {
            wait_for(&format!("node {i} reaches epoch {epoch}"), timeout, || {
                (self.epoch(i)? >= epoch).then_some(())
            });
        }
    }

    /// Waits until `n` more epochs have been sealed on every node in `nodes`: each must reach
    /// the epoch after the latest any of them is in now, plus `n - 1`. Returns that epoch.
    pub fn wait_for_sealed_epochs(&self, nodes: &[usize], n: u64, timeout: Duration) -> u64 {
        let now = nodes
            .iter()
            .filter_map(|&i| self.epoch(i))
            .max()
            .unwrap_or(0);
        let target = now + n;
        self.wait_for_epoch(nodes, target, timeout);
        target
    }

    /// Waits until every node in `nodes` answers with the same epoch, the same number of
    /// finalized payments and the same state root in one round of questions, and returns that
    /// status. The nodes keep sealing epochs meanwhile, so they are asked again until they
    /// agree.
    pub fn wait_for_agreement(&self, nodes: &[usize], timeout: Duration) -> NodeStatus {
        let deadline = Instant::now() + timeout;
        loop {
            let states: Vec<Option<NodeStatus>> = nodes.iter().map(|&i| self.status(i)).collect();
            let key = |s: &NodeStatus| (s.epoch, s.finalized_tx_count, s.state_root);
            if let Some(Some(first)) = states.first()
                && states
                    .iter()
                    .all(|s| s.as_ref().is_some_and(|s| key(s) == key(first)))
            {
                return *first;
            }
            assert!(
                Instant::now() < deadline,
                "nodes {nodes:?} did not agree on one state within {timeout:?}: {:?}",
                states
                    .iter()
                    .map(|s| s.map(|s| (s.epoch.0, s.finalized_tx_count, s.state_root)))
                    .collect::<Vec<_>>()
            );
            thread::sleep(POLL);
        }
    }

    /// Asks node `via` to open an Account for the key made from `seed` (a seed for [`NETWORK`]),
    /// signed by that key, with a starting grant of `grant` (test networks only). The Account
    /// exists from the next seal on.
    pub fn open_account(&self, seed: [u8; 32], grant: Amount, via: usize) -> Account {
        let (address, public_key, signature) =
            xcr_contracts::account_registration::sign_account_registration(
                &NETWORK.chain_domain(),
                &seed,
                DEFAULT_ACCOUNT_DAILY_LIMIT,
                grant,
            );
        let resp = rpc_call(
            self.addr(via),
            &NodeRpcRequest::RegisterAccount {
                address,
                public_key,
                grant_from_miner: grant,
                daily_limit: DEFAULT_ACCOUNT_DAILY_LIMIT,
                signature,
            },
            xcr_p2p::CONTRACT_SEAL_PATIENCE,
        )
        .expect("the node answers a registration");
        assert!(
            matches!(resp, NodeRpcResponse::AccountInfo { found: true, .. }),
            "the Pocket was not opened: {resp:?}"
        );
        Account { seed, address }
    }

    /// An Account's balance on node `i`, or `None` if the node has no such Account or does not
    /// answer.
    pub fn balance(&self, address: &Address, i: usize) -> Option<Amount> {
        match rpc_call(
            self.addr(i),
            &NodeRpcRequest::GetAccount { address: *address },
            RPC_TIMEOUT,
        ) {
            Ok(NodeRpcResponse::AccountInfo {
                found: true,
                balance,
                ..
            }) => Some(balance),
            _ => None,
        }
    }

    /// Waits until every node in `nodes` holds the Account at `address` with `balance`.
    pub fn wait_for_balance(
        &self,
        address: &Address,
        balance: Amount,
        nodes: &[usize],
        timeout: Duration,
    ) {
        for &i in nodes {
            wait_for(
                &format!("node {i} shows {address} holding {balance:?}"),
                timeout,
                || (self.balance(address, i)? == balance).then_some(()),
            );
        }
    }

    /// Makes a wallet file named `name` from `entropy` and opens its Account through node
    /// `via`, with the test networks' starting grant of 20 XCR. Returns the file and the
    /// Account's address.
    pub fn new_wallet(&self, name: &str, entropy: [u8; 32], via: usize) -> (WalletFile, Address) {
        let file = WalletFile::new(self.base.join(format!("{name}.wallet")));
        let (address, resp) = xcr_wallet::cli_init_wallet(&file, entropy, self.addr(via))
            .expect("the node answers a wallet's registration");
        assert!(
            matches!(resp, NodeRpcResponse::AccountInfo { found: true, .. }),
            "the wallet's Pocket was not opened: {resp:?}"
        );
        (file, address)
    }

    /// Sends a private payment of `amount` with `fee` from `wallet` to `to` (a stealth
    /// address, see [`recipient`]) through node `via`, as `xcr-cli pay` does.
    pub fn pay(
        &self,
        wallet: &WalletFile,
        to: &str,
        amount: Amount,
        fee: Amount,
        via: usize,
    ) -> io::Result<NodeRpcResponse> {
        xcr_wallet::cli_send_bulletproof_payment(wallet, to.as_bytes(), amount, fee, self.addr(via))
    }

    /// The node's own wallet (`node.wallet` in its data folder).
    pub fn node_wallet(&self, i: usize) -> WalletFile {
        WalletFile::new(self.data_dir(i).join("node.wallet"))
    }

    /// The balance of node `i`'s own wallet, as node `via` holds it.
    pub fn node_balance(&self, i: usize, via: usize) -> Option<Amount> {
        match xcr_wallet::cli_get_balance(&self.node_wallet(i), self.addr(via)) {
            Ok((
                _,
                NodeRpcResponse::AccountInfo {
                    found: true,
                    balance,
                    ..
                },
            )) => Some(balance),
            _ => None,
        }
    }
}

/// A node started with [`Testnet::start_lone_node`]. Dropping it stops it.
pub struct LoneNode {
    child: Child,
    /// Its own address.
    pub addr: SocketAddr,
    data_dir: PathBuf,
    log: PathBuf,
}

impl LoneNode {
    /// Its on-disk data folder (WAL, snapshots, seal chain).
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Everything it has printed.
    pub fn log(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }
}

impl Drop for LoneNode {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Starts a node `peer` process on the development network with `config`'s settings, on `port`,
/// with data folder `dir` and seeds `seeds`, appending what it prints to `log`.
fn start_node(
    binary: &Path,
    config: &Config,
    port: u16,
    dir: &Path,
    seeds: &[SocketAddr],
    log: &Path,
) -> Child {
    xcr_secrets::create_owner_only_dir(dir).expect("create owner-only node data folder");
    let out = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .expect("open the node's log");
    let err = out.try_clone().expect("share the node's log");
    let mut cmd = Command::new(binary);
    cmd.arg("peer")
        .args(["--network", "devnet"])
        .arg("--bind")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--data-dir")
        .arg(dir)
        .arg("--min-quorum-peers")
        .arg(config.min_quorum_peers.to_string())
        .arg("--epoch-ms")
        .arg(config.epoch_ms.to_string())
        .args(["--threads", "1", "--no-gpu", "--auto-update", "off"]);
    if config.rehearse_genesis_standby {
        cmd.arg("--rehearse-genesis-standby");
    }
    for seed in seeds {
        cmd.arg("--seed").arg(seed.to_string());
    }
    cmd.env_remove("XCR_SEED_PEERS")
        .env_remove("XCR_MINER_THREADS")
        .env_remove("XCR_AUTO_UPDATE")
        .env_remove("XCR_DEVNET_EDGE_RELAY")
        .env_remove("XCR_NODE_HANDSHAKE_SCHEME")
        .env_remove("XCR_PREFER_HANDSHAKE_V4")
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err));
    if config.edge_relay_rewards {
        cmd.env("XCR_DEVNET_EDGE_RELAY", "1");
    }
    if let Some(ref scheme) = config.handshake_scheme {
        cmd.env("XCR_NODE_HANDSHAKE_SCHEME", scheme);
    }
    cmd.spawn().expect("start xcr-testnet-node")
}

impl Drop for Testnet {
    fn drop(&mut self) {
        for i in 0..self.nodes.len() {
            self.kill(i);
        }
        if thread::panicking() {
            eprintln!(
                "The test network's data folders and logs are kept in {}",
                self.base.display()
            );
        } else {
            let _ = fs::remove_dir_all(&self.base);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_debug_redacts_seed() {
        let acct = Account {
            seed: [0xBA; 32],
            address: Address::from_bytes([0x12; 32]),
        };
        let dbg = format!("{acct:?}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
        assert!(!dbg.contains("186, 186, 186"), "seed leaked: {dbg}");
    }
}
