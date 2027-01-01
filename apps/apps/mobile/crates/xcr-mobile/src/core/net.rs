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

//! Light-client networking: the wallet's own lists of nodes and an RPC pool that moves between
//! them.
//!
//! A phone doesn't run a node, so it talks to other people's. It keeps its own list of them
//! ([`xcr_p2p::PeerBook`]): the built-in seeds only introduce it to others, requests go to the
//! nodes it was introduced to, and answers are checked against a node introduced by someone else.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use xcr_p2p::{
    NodeRpcRequest, NodeRpcResponse, PeerBook, PeerSource, PersistentRpcChannel, rpc_call,
};

const CALL_TIMEOUT: Duration = Duration::from_millis(2_500);
/// How long your own computer's node has to answer on the local network before the phone uses
/// another node for now.
const HOME_PROBE_TIMEOUT: Duration = Duration::from_millis(900);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Network {
    Testnet,
    Mainnet,
}

impl Network {
    pub fn label(self) -> &'static str {
        match self {
            Self::Testnet => "Practice network",
            Self::Mainnet => "Mainnet",
        }
    }

    /// The consensus network profile, which also picks the wallet's keys.
    pub fn profile(self) -> xcr_consensus::NetworkProfile {
        match self {
            Self::Testnet => xcr_consensus::NetworkProfile::TestnetBeta,
            Self::Mainnet => xcr_consensus::NetworkProfile::Mainnet,
        }
    }

    /// The network's name in wallet file names and in the `network` field of the shared
    /// `xcr_cli` contexts.
    pub(crate) fn tag(self) -> &'static str {
        match self {
            Self::Testnet => "practice",
            Self::Mainnet => "mainnet",
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::Testnet => "testnet",
            Self::Mainnet => "mainnet",
        }
    }

    pub fn from_code(s: &str) -> Self {
        if s == "mainnet" {
            Self::Mainnet
        } else {
            Self::Testnet
        }
    }

    /// Automatic network default at `now_unix`: `Testnet` before `2027-01-01T00:00:00Z`
    /// (`1_798_761_600`), flipping automatically to `Mainnet` at genesis with no new release.
    pub fn default_at(now_unix: u64) -> Self {
        let genesis = xcr_consensus::MAINNET_GENESIS_UNIX.max(1_798_761_600);
        if now_unix >= genesis {
            Self::Mainnet
        } else {
            Self::Testnet
        }
    }

    pub fn default_for_now() -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self::default_at(now)
    }

    pub fn seeds(self) -> Vec<SocketAddr> {
        xcr_p2p::resolve_network_bootstrap_peers(self.profile(), Duration::from_millis(1_500))
    }
}

/// The wallet's own lists of nodes, one per network ([`PeerBook`]), shared by the poller, the
/// command thread and the phone miner. Built-in seeds only introduce; requests go to the nodes
/// the wallet was introduced to, and the lists are saved in the app's folder.
#[derive(Clone)]
pub struct Nodes {
    testnet: Arc<Mutex<PeerBook>>,
    mainnet: Arc<Mutex<PeerBook>>,
    /// The folder the lists are saved in, if any.
    dir: Option<PathBuf>,
    /// Your own computer's node on each network (`core::home_node`): the first choice while
    /// it answers.
    home: Arc<Mutex<Home>>,
}

/// Your own computer's node addresses on each network (practice, mainnet), and the one that
/// answered last.
#[derive(Default)]
struct Home {
    addrs: [Vec<SocketAddr>; 2],
    up: [Option<SocketAddr>; 2],
}

fn slot(network: Network) -> usize {
    usize::from(network == Network::Mainnet)
}

impl Default for Nodes {
    /// Lists kept in memory only (an offline controller, tests).
    fn default() -> Self {
        Self::open(None)
    }
}

impl Nodes {
    /// The lists saved in `dir` (`peers-testnet.txt`, `peers-mainnet.txt`), or in memory only.
    pub fn open(dir: Option<&Path>) -> Self {
        let book = |network: Network| {
            Arc::new(Mutex::new(PeerBook::open(
                dir.map(|d| d.join(format!("peers-{}.txt", network.code()))),
                &network.seeds(),
            )))
        };
        Self {
            testnet: book(Network::Testnet),
            mainnet: book(Network::Mainnet),
            dir: dir.map(Path::to_path_buf),
            home: Arc::default(),
        }
    }

    pub fn book(&self, network: Network) -> Arc<Mutex<PeerBook>> {
        Arc::clone(match network {
            Network::Testnet => &self.testnet,
            Network::Mainnet => &self.mainnet,
        })
    }

    /// The node requests on `network` go to now: your own computer's while it answers, else one
    /// from the list.
    pub fn get(&self, network: Network) -> SocketAddr {
        if let Some(home) = self.home_up(network) {
            return home;
        }
        let fallback = || {
            network.seeds().first().copied().unwrap_or_else(|| {
                let port = match network {
                    Network::Testnet => 9501,
                    Network::Mainnet => 9500,
                };
                SocketAddr::from(([127, 0, 0, 1], port))
            })
        };
        self.book(network)
            .lock()
            .unwrap()
            .current(&xcr_crypto::os_random_32())
            .unwrap_or_else(fallback)
    }

    /// Sets your own computer's node addresses on `network` (none: no computer). Called with the
    /// open wallet's record, so a wallet opened next never uses another's.
    pub fn set_home(&self, network: Network, addrs: &[SocketAddr]) {
        let mut h = self.home.lock().unwrap();
        let i = slot(network);
        if h.addrs[i] != addrs {
            h.addrs[i] = addrs.to_vec();
            h.up[i] = None;
        }
    }

    /// Your own computer's node addresses on `network`.
    pub fn home(&self, network: Network) -> Vec<SocketAddr> {
        self.home.lock().unwrap().addrs[slot(network)].clone()
    }

    /// Your own computer's node on `network`, if it answered last time.
    pub fn home_up(&self, network: Network) -> Option<SocketAddr> {
        self.home.lock().unwrap().up[slot(network)]
    }

    /// Asks your own computer's node on `network` whether it is there (only on the local
    /// network, so the wait is short), and makes it the first choice if it answers. A node the
    /// list had set aside after failing (the phone was away from home) is counted as working
    /// again. Returns the address that answered.
    pub fn check_home(&self, network: Network) -> Option<SocketAddr> {
        let addrs = self.home(network);
        let answered = addrs.iter().copied().find(|a| {
            rpc_call(
                *a,
                &NodeRpcRequest::GetPeers { limit: 1 },
                HOME_PROBE_TIMEOUT,
            )
            .is_ok()
        });
        if let Some(a) = answered {
            self.book(network).lock().unwrap().worked(a);
        }
        let mut h = self.home.lock().unwrap();
        // The computer may have been removed meanwhile.
        let i = slot(network);
        h.up[i] = answered.filter(|a| h.addrs[i].contains(a));
        h.up[i]
    }

    /// Your own computer's node at `addr` didn't answer: use the list until it answers again.
    fn home_down(&self, network: Network, addr: SocketAddr) {
        let mut h = self.home.lock().unwrap();
        let i = slot(network);
        if h.up[i] == Some(addr) {
            h.up[i] = None;
        }
    }

    /// Takes `addr` off `network`'s list. `xcr_p2p::PeerBook` has no way to drop one node, so
    /// the list is written out without it and read back.
    pub fn forget(&self, network: Network, addr: SocketAddr) {
        {
            let mut h = self.home.lock().unwrap();
            let i = slot(network);
            h.addrs[i].retain(|a| *a != addr);
            if h.up[i] == Some(addr) {
                h.up[i] = None;
            }
        }
        let book = self.book(network);
        let mut b = book.lock().unwrap();
        let keep: Vec<(SocketAddr, PeerSource)> = b
            .known()
            .into_iter()
            .filter(|(a, s)| *a != addr && *s != PeerSource::BuiltIn)
            .collect();
        let seeds = network.seeds();
        match &self.dir {
            Some(dir) => {
                let file = dir.join(format!("peers-{}.txt", network.code()));
                let text: String = keep
                    .iter()
                    .map(|(a, s)| match s {
                        PeerSource::AddedByHand => format!("{a} hand\n"),
                        PeerSource::IntroducedBy(by) => format!("{a} via={by}\n"),
                        PeerSource::Nearby | PeerSource::BuiltIn => format!("{a} nearby\n"),
                    })
                    .collect();
                if super::storage::write_atomic(&file, text.as_bytes()).is_ok() {
                    *b = PeerBook::open(Some(file), &seeds);
                }
            }
            None => {
                let mut fresh = PeerBook::open(None, &seeds);
                for (a, s) in keep {
                    match s {
                        PeerSource::AddedByHand => fresh.add_by_hand(a),
                        _ => fresh.add_nearby(a),
                    }
                }
                *b = fresh;
            }
        }
    }

    /// Asks for introductions on `network` when its list is short. The network calls run on a
    /// copy, so nothing waits on the lock meanwhile.
    pub fn introduce_if_short(&self, network: Network) {
        let book = self.book(network);
        let mut copy = {
            let b = book.lock().unwrap();
            if !b.needs_introductions() {
                return;
            }
            b.clone()
        };
        // Nodes on the same Wi-Fi first: no server on the internet needed for them.
        let port = match network {
            Network::Testnet => 9501,
            Network::Mainnet => 9500,
        };
        let nearby = xcr_p2p::find_nearby_nodes(&[port], Duration::from_millis(800));
        for addr in &nearby {
            copy.add_nearby(*addr);
        }
        if copy.introduce_over_rpc(CALL_TIMEOUT) > 0 || !nearby.is_empty() {
            *book.lock().unwrap() = copy;
        }
    }
}

/// A persistent channel to the node in use, moving to another node from the wallet's list when
/// a call fails.
pub struct RpcPool {
    network: Network,
    nodes: Nodes,
    book: Arc<Mutex<PeerBook>>,
    target: SocketAddr,
    channel: Option<PersistentRpcChannel>,
}

/// Nodes tried for one call before giving up.
const TRIES_PER_CALL: usize = 3;

impl RpcPool {
    pub fn new(network: Network, nodes: Nodes) -> Self {
        let target = nodes.get(network);
        Self {
            network,
            book: nodes.book(network),
            nodes,
            target,
            channel: None,
        }
    }

    pub fn network(&self) -> Network {
        self.network
    }

    pub fn endpoint(&self) -> SocketAddr {
        self.target
    }

    /// Drops the open connection, e.g. after the app was backgrounded and the socket is stale.
    pub fn reset(&mut self) {
        self.channel = None;
    }

    /// Calls the node in use, moving to another one from the list when it doesn't answer.
    pub fn call(&mut self, req: &NodeRpcRequest) -> io::Result<NodeRpcResponse> {
        let mut last_err = io::Error::new(io::ErrorKind::NotConnected, "no nodes known");
        for _ in 0..TRIES_PER_CALL {
            match self.call_current(req) {
                Ok(resp) => {
                    self.book.lock().unwrap().worked(self.target);
                    return Ok(resp);
                }
                Err(e) => {
                    last_err = e;
                    self.move_off_current();
                }
            }
        }
        Err(last_err)
    }

    /// Moves to your own computer's node when it has answered and isn't the one in use.
    pub fn prefer_home(&mut self) {
        if let Some(home) = self.nodes.home_up(self.network)
            && home != self.target
        {
            self.target = home;
            self.channel = None;
        }
    }

    /// Stops using the current node (it failed, or disagreed with others) and picks another.
    pub fn move_off_current(&mut self) {
        self.channel = None;
        self.nodes.home_down(self.network, self.target);
        let mut book = self.book.lock().unwrap();
        book.failed(self.target);
        if let Some(next) = book.current(&xcr_crypto::os_random_32()) {
            self.target = next;
        }
    }

    /// Asks another node, introduced by someone else, the same question, to check the answer of
    /// the node in use. `None` when no other node is known or it didn't answer.
    pub fn second_opinion(
        &self,
        req: &NodeRpcRequest,
        not: &[SocketAddr],
    ) -> Option<(SocketAddr, NodeRpcResponse)> {
        let book = self.book.lock().unwrap();
        let entropy = xcr_crypto::os_random_32();
        let mut other = book.second_opinion(self.target, &entropy)?;
        if not.contains(&other) {
            other = book.second_opinion(self.target, &xcr_crypto::os_random_32())?;
            if not.contains(&other) {
                return None;
            }
        }
        drop(book);
        rpc_call(other, req, CALL_TIMEOUT).ok().map(|r| (other, r))
    }

    /// Asks `addr` directly, outside the pool's connection.
    pub fn ask(&self, addr: SocketAddr, req: &NodeRpcRequest) -> Option<NodeRpcResponse> {
        rpc_call(addr, req, CALL_TIMEOUT).ok()
    }

    /// Records that `addr` gave a wrong answer.
    pub fn report_wrong(&self, addr: SocketAddr) {
        self.book.lock().unwrap().failed(addr);
    }

    fn call_current(&mut self, req: &NodeRpcRequest) -> io::Result<NodeRpcResponse> {
        let target = self.target;
        if let Some(ch) = self.channel.as_mut() {
            if let Ok(resp) = ch.call(req, CALL_TIMEOUT) {
                return Ok(resp);
            }
            self.channel = None;
        }
        match PersistentRpcChannel::connect(target) {
            Ok(mut ch) => {
                let resp = ch.call(req, CALL_TIMEOUT)?;
                self.channel = Some(ch);
                Ok(resp)
            }
            Err(_) => rpc_call(target, req, CALL_TIMEOUT),
        }
    }
}
