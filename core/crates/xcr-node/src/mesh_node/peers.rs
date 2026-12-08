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

//! Peers: configuration, established sessions, the saved-peers file, handshakes and encrypted sends.

use super::*;

/// Configuration for a standalone P2P mesh validator / laptop participant node.
#[derive(Clone, Debug)]
pub struct MeshPeerConfig {
    pub network: NetworkProfile,
    pub bind_addr: SocketAddr,
    pub data_dir: PathBuf,
    pub seed_peers: Vec<SocketAddr>,
    pub min_quorum_peers: usize,
    pub epoch_interval: Duration,
    /// Rule table to run instead of the release's own for `network`, for multi-node upgrade
    /// tests (`RuleSchedule::with_local_test_activation`, refused on mainnet). `None` everywhere
    /// else.
    pub rules: Option<RuleSchedule>,
}

pub(super) struct EstablishedPeer {
    pub(super) address: Address,
    pub(super) static_x25519: [u8; 32],
    pub(super) cipher: SessionCipher,
    /// When this peer last sent us a frame we could decrypt.
    pub(super) last_heard: Instant,
    /// `(protocol_version, max_known_version, build_number)` from its `Hello`, if it sent one
    /// (releases from before `Hello` never do).
    pub(super) hello: Option<(u16, u16, u64)>,
    /// We sent our `Hello` on this session.
    pub(super) hello_sent: bool,
    /// When we last sent it: sent again every [`HELLO_RESEND`] until the peer's arrives, since
    /// one lost datagram must not cut two nodes off from each other.
    pub(super) hello_sent_at: Instant,
    /// When the session was set up: a peer that hasn't said `Hello` within [`HELLO_DEADLINE`]
    /// is dropped.
    pub(super) since: Instant,
    /// This node dialled the peer (it answered our handshake), rather than the peer dialling
    /// us. Only such peers can become anchors ([`super::anchors`]).
    pub(super) outbound: bool,
}

/// How long a new session may go without the peer's `Hello`. Until it arrives nothing else the
/// peer sends is taken; a peer that never sends one (a release from before `Hello`, or a node
/// still on an earlier run) is dropped and not dialled again for [`HELLO_BACKOFF`].
pub(super) const HELLO_DEADLINE: Duration = Duration::from_secs(10);
pub(super) const HELLO_BACKOFF: Duration = Duration::from_secs(600);
/// How often a node sends its `Hello` again while the peer's hasn't arrived.
pub(super) const HELLO_RESEND: Duration = Duration::from_secs(2);

/// The peers a node saved last time it ran, in its data folder: it dials them first, so after the
/// first run it needs neither its seed list nor any particular server.
pub const PEERS_FILE: &str = "peers.txt";
/// Most peers saved. The list is written when it changes, checked every 30 seconds.
pub(super) const SAVED_PEERS_MAX: usize = 128;
/// Most addresses kept to dial. A peer can only suggest a few at a time, but many of them could
/// otherwise grow the list without bound.
pub(super) const MAX_KNOWN_TARGETS: usize = 512;
/// Hard cap on concurrent established sessions (`NODE-08`), plus per-IP and per-subnet limits.
pub(super) const MAX_ESTABLISHED_SESSIONS: usize = 2_048;
pub(super) const MAX_SESSIONS_PER_IP: usize = 4;
pub(super) const MAX_SESSIONS_PER_SUBNET: usize = 16;
/// Maximum unanswered dial attempts before a non-seed/non-anchor target is evicted (`NODE-07`).
pub(super) const MAX_TARGET_DIAL_FAILURES: u32 = 5;

/// Computes the `/24` IPv4 or `/48` IPv6 subnet bucket key for Sybil session rate-limiting (`NODE-08`).
pub(super) fn session_subnet_bucket(ip: std::net::IpAddr) -> [u8; 7] {
    match xcr_p2p::canonical_peer_addr(SocketAddr::new(ip, 1)).ip() {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            [4, o[0], o[1], o[2], 0, 0, 0]
        }
        std::net::IpAddr::V6(v6) => {
            let o = v6.octets();
            [6, o[0], o[1], o[2], o[3], o[4], o[5]]
        }
    }
}
/// Most peers from one network range in a wallet's introductions ([`xcr_p2p::varied_sample`]).
pub(super) const PEERS_PER_RANGE: usize = 2;

/// A peer counts as online if we heard from it this recently. Validators gossip every epoch
/// (60 s on the public testnet), so a live peer is never quiet for this long.
pub(super) const PEER_ONLINE_WINDOW: Duration = Duration::from_secs(180);
/// Sessions silent for this long are dropped. A peer that comes back re-handshakes.
pub(super) const PEER_SESSION_IDLE_DROP: Duration = Duration::from_secs(600);
/// How long a session must have carried nothing this node could open before a packet it
/// cannot open, from that address, makes it handshake again.
pub(super) const REHANDSHAKE_SILENCE: Duration = Duration::from_secs(20);
/// The shortest gap between two such handshakes toward one address.
pub(super) const REHANDSHAKE_EVERY: Duration = Duration::from_secs(10);
/// How far back the "peers seen" count looks.
pub(super) const PEER_SEEN_WINDOW: Duration = Duration::from_secs(24 * 3600);

/// Distinct peer identities (one per node, however many sockets it used) heard from within
/// `window`.
pub(super) fn peers_heard_within(
    sessions: &BTreeMap<SocketAddr, EstablishedPeer>,
    window: Duration,
) -> u32 {
    sessions
        .values()
        .filter(|p| p.last_heard.elapsed() < window)
        .map(|p| p.address)
        .collect::<BTreeSet<_>>()
        .len() as u32
}

/// The peers saved in `data_dir` last time ([`PEERS_FILE`]); none if there's no list yet.
pub(super) fn load_saved_peers(data_dir: &Path) -> Vec<SocketAddr> {
    fs::read_to_string(data_dir.join(PEERS_FILE))
        .map(|text| {
            text.lines()
                .filter_map(|l| l.trim().parse().ok())
                .take(SAVED_PEERS_MAX)
                .collect()
        })
        .unwrap_or_default()
}

/// Writes `peers` to `data_dir` ([`PEERS_FILE`]), whole or not at all.
pub(super) fn save_peers(data_dir: &Path, peers: &[SocketAddr]) {
    if peers.is_empty() {
        return;
    }
    let text: String = peers.iter().map(|p| format!("{p}\n")).collect();
    let tmp = data_dir.join(format!("{PEERS_FILE}.tmp"));
    if xcr_durable_fs::write_synced(&tmp, text.as_bytes()).is_ok() {
        let _ = xcr_durable_fs::rename_durably(&tmp, &data_dir.join(PEERS_FILE));
    }
}

/// Starts a handshake with `target_addr`: flight 1, behind the cookie the target handed us.
/// Without a fresh cookie it asks for one instead (one full-size datagram, at most once a
/// second); the dial loop starts the handshake once the cookie has arrived.
pub(super) fn initiate_handshake(
    endpoint: &mut DatagramEndpoint,
    identity: &PeerIdentity,
    network_id: &Hash32,
    target_addr: SocketAddr,
    pending: &mut BTreeMap<SocketAddr, (InitiatorHandshake, Instant)>,
    counter: &mut u64,
) -> io::Result<()> {
    let Some(cookie) = endpoint.peer_cookie(&target_addr) else {
        endpoint.request_cookie(target_addr)?;
        return Ok(());
    };
    *counter = counter.wrapping_add(1);
    let ent = domain_hash(
        "XCR.MESH.HS_INIT.V1",
        &[
            &counter.to_le_bytes(),
            &target_addr.port().to_le_bytes(),
            &xcr_crypto::os_random_32(),
        ],
    )
    .0;
    let (state, init_msg) = InitiatorHandshake::start(identity, network_id, &ent);
    pending.insert(target_addr, (state, Instant::now()));
    let payload = P2pHandshakePacket::Init {
        cookie,
        init: init_msg,
    }
    .encode();
    endpoint.send_1rtt_raw(target_addr, ChannelTag::P2pHandshake, &payload)?;
    Ok(())
}

pub(super) fn send_encrypted(
    endpoint: &mut DatagramEndpoint,
    sessions: &mut BTreeMap<SocketAddr, EstablishedPeer>,
    peer_addr: SocketAddr,
    msg: &P2pMessage,
) -> io::Result<()> {
    if let Some(peer) = sessions.get_mut(&peer_addr) {
        let sealed = peer.cipher.seal(&msg.encode());
        endpoint.send_1rtt_raw(peer_addr, ChannelTag::P2pEncryptedMesh, &sealed)?;
    }
    Ok(())
}

/// Minimum interval between background non-blocking seed DNS re-resolutions when isolated (`connected_peers == 0`).
pub const SEED_DNS_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

const SEED_DNS_WORKER_TIMEOUT: Duration = Duration::from_millis(1_500);

pub(super) fn seed_specs_for_network(network: NetworkProfile) -> Vec<String> {
    if !matches!(
        network,
        NetworkProfile::TestnetBeta | NetworkProfile::Mainnet
    ) {
        return Vec::new();
    }
    let mut specs: Vec<String> = network
        .seed_nodes()
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    if let Ok(extra) = std::env::var("XCR_SEED_PEERS") {
        for item in extra.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if !specs.iter().any(|existing| existing == item) {
                specs.push(item.to_owned());
            }
        }
    }
    specs
}

pub(super) fn spawn_nonblocking_seed_dns_refresh(
    specs: Vec<String>,
    timeout: Duration,
) -> mpsc::Receiver<Vec<SocketAddr>> {
    use std::net::ToSocketAddrs;

    let (outer_tx, outer_rx) = mpsc::channel::<Vec<SocketAddr>>();
    let _ = thread::Builder::new()
        .name("xcr-seed-dns".to_owned())
        .spawn(move || {
            let mut literal_or_resolved = Vec::new();
            let mut dns_specs = Vec::new();
            for spec in specs {
                if let Ok(addr) = spec.parse::<SocketAddr>() {
                    if !literal_or_resolved.contains(&addr) {
                        literal_or_resolved.push(addr);
                    }
                } else {
                    dns_specs.push(spec);
                }
            }
            if !dns_specs.is_empty() {
                let (tx, rx) = mpsc::channel::<(usize, Vec<SocketAddr>)>();
                let pending = dns_specs.len();
                for (idx, host_spec) in dns_specs.into_iter().enumerate() {
                    let worker_tx = tx.clone();
                    let _ = thread::spawn(move || {
                        if let Ok(iter) = host_spec.to_socket_addrs() {
                            let _ = worker_tx.send((idx, iter.collect()));
                        } else {
                            let _ = worker_tx.send((idx, Vec::new()));
                        }
                    });
                }
                drop(tx);
                let deadline = Instant::now() + timeout;
                let mut slots: Vec<Option<Vec<SocketAddr>>> = vec![None; pending];
                let mut received = 0usize;
                while received < pending {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    match rx.recv_timeout(deadline - now) {
                        Ok((idx, addrs)) => {
                            if idx < slots.len() {
                                slots[idx] = Some(addrs);
                            }
                            received += 1;
                        }
                        Err(_) => break,
                    }
                }
                for addrs in slots.into_iter().flatten() {
                    for addr in addrs {
                        if !literal_or_resolved.contains(&addr) {
                            literal_or_resolved.push(addr);
                        }
                    }
                }
            }
            let _ = outer_tx.send(literal_or_resolved);
        });
    outer_rx
}

impl NodeState {
    /// Merges newly resolved seed `SocketAddr`s into `self.cfg.seed_peers` and `self.known_targets`,
    /// returning how many new canonical seed addresses were added.
    pub(super) fn absorb_resolved_seeds(&mut self, resolved: &[SocketAddr]) -> usize {
        let mut added = 0usize;
        for &addr in resolved {
            let canonical = xcr_p2p::canonical_peer_addr(addr);
            if canonical == self.actual_bind || canonical.port() == 0 {
                continue;
            }
            let already_seed = self
                .cfg
                .seed_peers
                .iter()
                .any(|&s| xcr_p2p::canonical_peer_addr(s) == canonical);
            if !already_seed {
                self.cfg.seed_peers.push(addr);
                added += 1;
            }
            if self.known_targets.contains(&canonical)
                || self.known_targets.len() < MAX_KNOWN_TARGETS
            {
                self.known_targets.insert(canonical);
            }
        }
        added
    }

    /// Polls any in-flight background seed DNS resolution and, when `connected_peers == 0` on
    /// `TestnetBeta` or `Mainnet`, triggers a fresh non-blocking DNS refresh at most once every 30s.
    pub(super) fn poll_seed_dns_refresh(&mut self) {
        if let Some(rx) = &self.seed_dns_rx {
            match rx.try_recv() {
                Ok(resolved) => {
                    self.seed_dns_rx = None;
                    self.absorb_resolved_seeds(&resolved);
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.seed_dns_rx = None;
                }
                Err(mpsc::TryRecvError::Empty) => return,
            }
        }
        if !matches!(
            self.cfg.network,
            NetworkProfile::TestnetBeta | NetworkProfile::Mainnet
        ) {
            return;
        }
        if peers_heard_within(&self.sessions, PEER_ONLINE_WINDOW) > 0 {
            return;
        }
        if self
            .last_seed_dns_refresh
            .is_some_and(|t| t.elapsed() < SEED_DNS_REFRESH_INTERVAL)
        {
            return;
        }
        let specs = seed_specs_for_network(self.cfg.network);
        self.last_seed_dns_refresh = Some(Instant::now());
        if !specs.is_empty() {
            self.seed_dns_rx = Some(spawn_nonblocking_seed_dns_refresh(
                specs,
                SEED_DNS_WORKER_TIMEOUT,
            ));
        }
    }
}
