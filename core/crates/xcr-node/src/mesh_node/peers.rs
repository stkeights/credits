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

//! Peers: configuration, established sessions, the saved-peers file, handshakes and encrypted sends.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: Session table capacities, per-IP/per-subnet admission limits, ban
//!   scoring, and idle timeout constants delegate to
//!   `xcr_wire_protocol::session_machine::{IpSubnetBucket, PeerAdmissionTable}`; this module
//!   retains local saved-peers file I/O, Noise handshakes, and background peer discovery.

use super::*;
pub(super) use xcr_wire_protocol::session_machine::IpSubnetBucket as WireSubnetBucket;
pub(super) use xcr_wire_protocol::session_machine::{
    DEFAULT_BAN_SCORE_THRESHOLD, PeerAdmissionConfig, PeerAdmissionTable, PeerDirection,
};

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
    pub(super) session: xcr_p2p::Session,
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
    /// When we most recently emitted our `Hello` on this session, used to answer crashed-and-restarted
    /// peers on the first RTT after re-handshake while rate-limiting rapid `Hello` replies (`S4-03`).
    pub(super) last_hello_sent: Option<Instant>,
    /// When the session was set up: a peer that hasn't said `Hello` within [`HELLO_DEADLINE`]
    /// is dropped.
    pub(super) since: Instant,
    /// This node dialled the peer (it answered our handshake), rather than the peer dialling
    /// us. Only such peers can become anchors ([`super::anchors`]).
    pub(super) outbound: bool,
    /// True for inbound Handshake V4 sessions admitted on Flight 3 whose Flight-4 `ResponderAuth`
    /// has not yet been confirmed by a decrypted `Hello` (`RC-CORE-2-05`). Prevents Flight-4
    /// packet loss from poisoning `hello_backoff` for 10 minutes even after the 15 s
    /// `v4_responder_auth_cache` TTL expires.
    pub(super) v4_inbound_flight4_pending: bool,
    /// Read-only per-peer traffic counters and EWMA RTT telemetry state.
    pub(super) telemetry: PeerTelemetryState,
}

/// How long a new session may go without the peer's `Hello`. Until it arrives nothing else the
/// peer sends is taken; a peer that never sends one (a release from before `Hello`, or a node
/// still on an earlier run) is dropped and not dialled again for [`HELLO_BACKOFF`].
pub(super) const HELLO_DEADLINE: Duration = Duration::from_secs(10);
pub(super) const HELLO_BACKOFF: Duration = Duration::from_secs(600);
/// How often a node sends its `Hello` again while the peer's hasn't arrived.
pub(super) const HELLO_RESEND: Duration = Duration::from_secs(2);
/// Healthy greeted session recency window within which a second socket presenting the same
/// peer identity is suppressed as an alternate/NAT-reflexive socket rather than evicting the
/// healthy session (`C3`).
pub(super) const SAME_ID_HEALTHY_WINDOW: Duration = Duration::from_secs(15);
/// Suppression TTL for alternate sockets of a peer already holding a healthy session (`C3`).
pub(super) const ALT_SOCKET_SUPPRESS_TTL: Duration = Duration::from_secs(60);
/// Bounded capacity of the suppressed alternate-socket cache (`C3`).
pub(super) const MAX_ALT_SOCKET_ENTRIES: usize = 1_024;

/// The peers a node saved last time it ran, in its data folder: it dials them first, so after the
/// first run it needs neither its seed list nor any particular server.
pub const PEERS_FILE: &str = "peers.txt";
/// Most peers saved. The list is written when it changes, checked every 30 seconds.
pub(super) const SAVED_PEERS_MAX: usize = 128;
/// Most addresses kept to dial. A peer can only suggest a few at a time, but many of them could
/// otherwise grow the list without bound.
pub(super) const MAX_KNOWN_TARGETS: usize = 512;
/// Hard cap on concurrent established sessions (`NODE-08`), plus per-IP and per-subnet limits.
pub(super) const MAX_ESTABLISHED_SESSIONS: usize =
    xcr_wire_protocol::session_machine::MAX_ESTABLISHED_SESSIONS;
/// Dedicated outbound session slot reservation (25% of [`MAX_ESTABLISHED_SESSIONS`]) so inbound
/// peer floods can never consume 100% of the session table and eclipse outbound connectivity (`H-4`).
#[allow(dead_code)]
pub(super) const OUTBOUND_SESSION_RESERVE: usize =
    xcr_wire_protocol::session_machine::OUTBOUND_SESSION_RESERVE;
/// Maximum concurrent inbound sessions admitted without eating into [`OUTBOUND_SESSION_RESERVE`].
pub(super) const MAX_INBOUND_SESSIONS: usize =
    xcr_wire_protocol::session_machine::MAX_INBOUND_SESSIONS;
pub(super) const MAX_SESSIONS_PER_IP: usize =
    xcr_wire_protocol::session_machine::MAX_SESSIONS_PER_IP;
/// Maximum concurrent active peer sessions or directory entries admitted from any single public
/// `/16` IPv4 (including `::ffff:` IPv4-mapped IPv6) or `/32` IPv6 routing prefix (`IFR-09`).
pub const MAX_PEER_SESSIONS_PER_SUBNET: usize =
    xcr_wire_protocol::session_machine::MAX_PEER_SESSIONS_PER_SUBNET;

/// Constructs a [`PeerAdmissionTable`] configured with this node's caps and explicit `seed_peers`
/// exemptions (`xcr_wire_protocol::session_machine`).
pub(super) fn new_peer_admission_table(seed_peers: &[SocketAddr]) -> PeerAdmissionTable {
    let mut table = PeerAdmissionTable::new(PeerAdmissionConfig::default());
    for &seed in seed_peers {
        table.add_seed_peer(seed);
    }
    table
}

/// Classifies `addr` into its wire-protocol IPv4 `/24` or IPv6 `/48` eclipse-defence bucket
/// (`xcr_wire_protocol::session_machine::IpSubnetBucket`).
#[cfg(test)]
pub(super) fn wire_subnet_bucket(addr: SocketAddr) -> WireSubnetBucket {
    WireSubnetBucket::of_socket(addr)
}
/// Minimum connected sessions above which non-public nodes skip redundant Mainline DHT queries
/// (`S4-01`: only publicly reachable dyadic announcers re-announce at `MAINLINE_DHT_REANNOUNCE_INTERVAL`).
const DHT_CONNECTED_SKIP_THRESHOLD: usize = 16;
/// Maximum unanswered dial attempts before a non-seed/non-anchor target is evicted (`NODE-07`).
pub(super) const MAX_TARGET_DIAL_FAILURES: u32 = 5;

/// Returns `true` when `peer_addr` may be admitted into `occupied_addrs` under the
/// [`MAX_PEER_SESSIONS_PER_SUBNET`] `/24` IPv4 (including `::ffff:` IPv4-mapped IPv6) and `/48`
/// IPv6 eclipse-defence cap (`IFR-09`, `S4-02`).
///
/// Loopback/unspecified addresses (`WireSubnetBucket::Loopback`), addresses already present in
/// `occupied_addrs`, and explicitly configured `seed_peers` are exempt.
pub(super) fn peer_subnet_admission_allowed<'a>(
    peer_addr: SocketAddr,
    occupied_addrs: impl IntoIterator<Item = &'a SocketAddr>,
    seed_peers: &[SocketAddr],
) -> bool {
    let canonical = xcr_p2p::canonical_peer_addr(peer_addr);
    let bucket = WireSubnetBucket::of_socket(canonical);
    if bucket == WireSubnetBucket::Loopback {
        return true;
    }
    if seed_peers
        .iter()
        .any(|&seed| xcr_p2p::canonical_peer_addr(seed) == canonical)
    {
        return true;
    }
    let mut occupied = 0usize;
    for &existing in occupied_addrs {
        let existing_canon = xcr_p2p::canonical_peer_addr(existing);
        if existing_canon == canonical {
            return true;
        }
        if WireSubnetBucket::of_socket(existing_canon) == bucket {
            occupied += 1;
            if occupied >= MAX_PEER_SESSIONS_PER_SUBNET {
                return false;
            }
        }
    }
    true
}

/// Filters committee candidates by public `/16` IPv4 and `/32` IPv6 diversity (`IFR-09`, `CR-15`)
/// using known peer IPs from active sessions (including Handshake V4 verified validator bindings
/// in `v4_validator_addrs`) and the Kademlia directory (`None` when local or unknown).
#[allow(dead_code)]
pub(super) fn filter_committee_candidates_for_known_peers(
    candidates: Vec<QuorumMember>,
    sessions: &BTreeMap<SocketAddr, EstablishedPeer>,
    dht: &KademliaRoutingTable,
) -> Vec<QuorumMember> {
    filter_committee_candidates_for_known_peers_with_v4(candidates, sessions, dht, None)
}

/// [`filter_committee_candidates_for_known_peers`] honoring verified Handshake V4 consensus
/// validator bindings (`CR-15`) so post-lattice V4 peers count under their validator `Address`
/// for `/16`/`/32` IP diversity caps.
#[allow(dead_code)]
pub(super) fn filter_committee_candidates_for_known_peers_with_v4(
    candidates: Vec<QuorumMember>,
    sessions: &BTreeMap<SocketAddr, EstablishedPeer>,
    dht: &KademliaRoutingTable,
    v4_validator_addrs: Option<&BTreeMap<SocketAddr, Address>>,
) -> Vec<QuorumMember> {
    let mut ip_by_id: BTreeMap<Address, std::net::IpAddr> = BTreeMap::new();
    for peer in dht.all_peers() {
        ip_by_id
            .entry(peer.address)
            .or_insert_with(|| xcr_p2p::canonical_peer_addr(peer.socket_addr).ip());
    }
    for (&sock, session) in sessions {
        let canon = xcr_p2p::canonical_peer_addr(sock);
        let ip = canon.ip();
        ip_by_id.insert(session.address, ip);
        if let Some(&val_addr) = v4_validator_addrs.and_then(|m| m.get(&canon)) {
            ip_by_id.insert(val_addr, ip);
        }
    }
    let tagged = candidates
        .into_iter()
        .map(|member| {
            let ip = ip_by_id.get(&member.address).copied();
            (member, ip)
        })
        .collect();
    xcr_consensus::filter_candidates_by_subnet_cap(tagged, xcr_consensus::MAX_VALIDATORS_PER_SUBNET)
}
/// Most peers from one network range in a wallet's introductions ([`xcr_p2p::varied_sample`]).
pub(super) const PEERS_PER_RANGE: usize = 2;

/// A peer counts as online if we heard from it this recently. Validators gossip every epoch
/// (60 s on the public testnet), so a live peer is never quiet for this long.
pub(super) const PEER_ONLINE_WINDOW: Duration = Duration::from_secs(180);
/// Sessions silent for this long are dropped. A peer that comes back re-handshakes.
pub(super) const PEER_SESSION_IDLE_DROP: Duration =
    Duration::from_millis(xcr_wire_protocol::session_machine::DEFAULT_SESSION_IDLE_TIMEOUT_MS);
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
    let _ = xcr_durable_fs::replace_file_durably(&data_dir.join(PEERS_FILE), text.as_bytes());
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

/// Maximum invalid full-size Flight-4 `ResponderAuth` recovery retries permitted per peer
/// before dropping an outbound V4 handshake (`RB3-MED-02`).
pub(super) const MAX_V4_INVALID_AUTH_RETRIES: u8 = 8;
/// Interval between retransmissions of an unanswered V4 handshake flight (`Init` or fragmented
/// ~30 KiB `SLH-DSA-256s` `InitiatorAuth`) under UDP packet loss (`C3`).
pub(super) const V4_FLIGHT_RESEND_INTERVAL: Duration = Duration::from_millis(1_500);
/// Maximum retransmissions of an unanswered V4 handshake flight within the handshake TTL (`C3`).
pub(super) const MAX_V4_FLIGHT_RESENDS: u8 = 6;
/// Minimum interval between cached Flight-4 (`ResponderAuth`) resends for duplicate Flight-3
/// retransmissions under packet loss (`C3`).
pub(super) const V4_RESPONDER_AUTH_RESEND_INTERVAL: Duration = Duration::from_millis(1_000);
/// Maximum cached responder Flight-4 entries kept for duplicate Flight-3 recovery under loss.
pub(super) const MAX_V4_RESPONDER_AUTH_CACHE: usize = 64;

/// Cached responder Flight-4 (`ResponderAuth`) entry allowing `O(1)` recovery (zero re-signing,
/// zero crypto, bounded anti-amplification) when a fragmented ~30 KiB `SLH-DSA-256s` Flight-4
/// drops a datagram under WAN loss and the initiator retransmits its identical Flight-3 (`C3`).
pub(super) struct CachedV4ResponderAuth {
    pub(super) auth_digest: Hash32,
    pub(super) reply_payload: Vec<u8>,
    pub(super) created_at: Instant,
    pub(super) last_sent: Instant,
    pub(super) resends: u8,
}

/// Minimum valid `HandshakeAuthV4::ciphertext` byte length for the negotiated V4 suite, matching
/// `xcr-p2p`'s inbound Flight-3 anti-DoS pre-check (`RB3-MED-02`). Rejects 100% of single-UDP-packet
/// spoofs and wrong-suite Flight-4 packets in `O(1)` before consuming `InitiatorHandshakeV4`.
pub(super) const fn min_v4_auth_ciphertext_len(chosen_suite: u8) -> usize {
    match chosen_suite {
        xcr_crypto::SUITE_V4_MLKEM768_SLHDSA256S | xcr_crypto::SUITE_V4_MLKEM1024_SLHDSA256S => {
            29_900
        }
        xcr_crypto::SUITE_V4_MLKEM1024_HYBRID87 => 7_000,
        xcr_crypto::SUITE_V4_MLKEM768_HYBRID65 => 5_000,
        _ => 5_000,
    }
}

/// Pending outbound Handshake V4 state tracking negotiated suite bounds and retry counts so
/// spoofed single-packet / wrong-suite / premature / zero-tag Flight-4 packets never touch
/// `state`, and full-size forged Flight-4 packets recover cleanly over V4 (`RB3-MED-02`).
pub(super) struct PendingHandshakeV4 {
    pub(super) state: Option<xcr_p2p::InitiatorHandshakeV4>,
    pub(super) chosen_suite: Option<u8>,
    pub(super) ephemeral_pub: [u8; 32],
    pub(super) invalid_auth_attempts: u8,
    pub(super) started: Instant,
    /// Wire-encoded latest outbound V4 flight (`Init` before Flight 2, `InitiatorAuth` after
    /// Flight 2) cached for bounded retransmission under fragmented `SLH-DSA-256s` UDP loss (`C3`).
    pub(super) last_flight_payload: Vec<u8>,
    pub(super) last_sent: Instant,
    pub(super) resends: u8,
}

/// Initiates an outbound suite-agile Handshake V4 (`SLH-DSA-256s` / `HybridMlDsa87` / `Hybrid65` +
/// `ML-KEM-1024` / `ML-KEM-768`, Item 10, `RB3-MED-02`).
pub(super) fn initiate_handshake_v4(
    endpoint: &mut DatagramEndpoint,
    agile_identity: &xcr_crypto::AgilePeerIdentity,
    network_id: &Hash32,
    target_addr: SocketAddr,
    pending_v4: &mut BTreeMap<SocketAddr, PendingHandshakeV4>,
    counter: &mut u64,
) -> io::Result<()> {
    initiate_handshake_v4_with_retries(
        endpoint,
        agile_identity,
        network_id,
        target_addr,
        pending_v4,
        counter,
        0,
    )
}

/// Like [`initiate_handshake_v4`], preserving the peer's `invalid_auth_attempts` budget across
/// bounded V4 recovery after a full-size forged Flight-4 packet (`RB3-MED-02`).
pub(super) fn initiate_handshake_v4_with_retries(
    endpoint: &mut DatagramEndpoint,
    agile_identity: &xcr_crypto::AgilePeerIdentity,
    network_id: &Hash32,
    target_addr: SocketAddr,
    pending_v4: &mut BTreeMap<SocketAddr, PendingHandshakeV4>,
    counter: &mut u64,
    invalid_auth_attempts: u8,
) -> io::Result<()> {
    let target_addr = xcr_p2p::canonical_peer_addr(target_addr);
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
    let kem_suite = match agile_identity.scheme() {
        SignatureScheme::SlhDsa256s | SignatureScheme::HybridMlDsa87 => {
            xcr_p2p::KemSuiteId::X25519MlKem1024Shake256
        }
        _ => xcr_p2p::KemSuiteId::X25519MlKem768,
    };
    let supported_suites = xcr_p2p::DEFAULT_V4_SUPPORTED_SUITES;
    let Some((state, init_msg)) = xcr_p2p::InitiatorHandshakeV4::start_with_entropy(
        agile_identity,
        network_id,
        kem_suite,
        supported_suites,
        &ent,
    ) else {
        return Ok(());
    };
    let ephemeral_pub = init_msg.ephemeral_pub;
    let payload = xcr_p2p::HandshakePacketV4::Init {
        cookie,
        init: init_msg,
    }
    .encode();
    let now = Instant::now();
    pending_v4.insert(
        target_addr,
        PendingHandshakeV4 {
            state: Some(state),
            chosen_suite: None,
            ephemeral_pub,
            invalid_auth_attempts,
            started: now,
            last_flight_payload: payload.clone(),
            last_sent: now,
            resends: 0,
        },
    );
    endpoint.send_1rtt_raw(target_addr, ChannelTag::P2pHandshake, &payload)?;
    Ok(())
}

pub(super) fn send_encrypted(
    endpoint: &mut DatagramEndpoint,
    sessions: &mut BTreeMap<SocketAddr, EstablishedPeer>,
    peer_addr: SocketAddr,
    msg: &P2pMessage,
) -> io::Result<()> {
    let now = Instant::now();
    if let Some(peer) = sessions.get_mut(&peer_addr)
        && let Ok(sealed) = peer.session.seal(&msg.encode(), now)
    {
        endpoint.send_1rtt_raw(peer_addr, ChannelTag::P2pEncryptedMesh, &sealed)?;
        peer.telemetry.record_tx(
            sealed.len() as u64,
            local_telemetry::classify_p2p_message(msg),
        );
        if matches!(msg, P2pMessage::DiscoverPing { .. }) {
            peer.telemetry.last_ping_sent_at = Some(now);
        }
    }
    Ok(())
}

/// Minimum interval between background non-blocking LAN + Mainline DHT peer discovery when
/// isolated (`connected_peers == 0`).
pub const PEER_DISCOVERY_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// Periodic interval to refresh this node's `announce_peer` registration in the public BitTorrent
/// Mainline DHT while connected so future cold-start nodes can discover it.
const MAINLINE_DHT_REANNOUNCE_INTERVAL: Duration = Duration::from_secs(15 * 60);

const PEER_DISCOVERY_WORKER_TIMEOUT: Duration = Duration::from_secs(8);

pub(super) fn operator_peer_specs_for_network(network: NetworkProfile) -> Vec<String> {
    if !matches!(
        network,
        NetworkProfile::TestnetBeta | NetworkProfile::Mainnet
    ) {
        return Vec::new();
    }
    // Purely seedless: only operator-supplied `XCR_SEED_PEERS` overrides (if any);
    // zero hardcoded seed IPs and zero DNS seed lookups.
    let mut specs: Vec<String> = Vec::new();
    if let Ok(extra) = std::env::var("XCR_SEED_PEERS") {
        for item in extra.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if !specs.iter().any(|existing| existing == item) {
                specs.push(item.to_owned());
            }
        }
    }
    specs
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_nonblocking_peer_discovery_refresh(
    network: NetworkProfile,
    local_node_id: Hash32,
    announce_port: Option<u16>,
    publicly_reachable: bool,
    estimated_network_nodes: u64,
    router_cache_path: Option<PathBuf>,
    specs: Vec<String>,
    timeout: Duration,
    in_flight_guard: Arc<AtomicBool>,
) -> mpsc::Receiver<Vec<SocketAddr>> {
    use std::net::ToSocketAddrs;

    struct ClearOnDrop(Arc<AtomicBool>);
    impl Drop for ClearOnDrop {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }

    let (outer_tx, outer_rx) = mpsc::channel::<Vec<SocketAddr>>();
    let guard = ClearOnDrop(in_flight_guard);
    let _ = thread::Builder::new()
        .name("xcr-peer-discovery".to_owned())
        .spawn(move || {
            let _guard = guard;
            let deadline = Instant::now() + timeout;
            // 1. Local LAN UDP broadcast discovery (zero external infrastructure).
            let mut discovered = xcr_p2p::find_nearby_nodes(
                xcr_p2p::network_lan_discovery_ports(network),
                timeout.min(Duration::from_millis(500)),
            );
            xcr_p2p::wallet_peers::shuffle_addrs(&mut discovered);

            // 2. Ownerless global discovery & dyadic self-announcement via public BitTorrent
            //    Mainline DHT (`S4-01`, `[S3-01]`, `[CRIT-2]`) with adaptive dyadic sharding,
            //    dual-day rollover, BEP-32 IPv6 dual-stack, public-reachability gate, O(1/N)
            //    announce lottery, and `dht_routers.bin` cache.
            let dht_budget = deadline.saturating_duration_since(Instant::now());
            if !dht_budget.is_zero() {
                let mut dht_cfg = xcr_p2p::DhtDiscoveryConfig::new(network, dht_budget);
                dht_cfg.announce_port = announce_port;
                dht_cfg.publicly_reachable = publicly_reachable;
                dht_cfg.estimated_network_nodes = estimated_network_nodes;
                dht_cfg.router_cache_path = router_cache_path;
                for addr in xcr_p2p::find_and_announce_dyadic_dht_peers(&dht_cfg, &local_node_id) {
                    if !discovered.contains(&addr) {
                        discovered.push(addr);
                    }
                }
            }

            let mut literal_peers = Vec::new();
            let mut host_specs = Vec::new();
            for spec in specs {
                if let Ok(addr) = spec.parse::<SocketAddr>() {
                    if !literal_peers.contains(&addr) {
                        literal_peers.push(addr);
                    }
                } else {
                    host_specs.push(spec);
                }
            }
            if !host_specs.is_empty() {
                let (tx, rx) = mpsc::channel::<(usize, Vec<SocketAddr>)>();
                let pending = host_specs.len();
                for (idx, host_spec) in host_specs.into_iter().enumerate() {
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
                        if !discovered.contains(&addr) {
                            discovered.push(addr);
                        }
                    }
                }
            }
            for addr in literal_peers {
                if !discovered.contains(&addr) {
                    discovered.push(addr);
                }
            }
            let _ = outer_tx.send(discovered);
        });
    outer_rx
}

impl NodeState {
    /// Estimates total live network scale using a Sybil-resistant `KADEMLIA_K`-th closest
    /// distinct-subnet (`/24` IPv4 / `/56` IPv6) Kademlia estimator (`HI-22`, `S4-01`, `S4-08`).
    ///
    /// Grinding 1–19 close peer addresses (or any number from fewer than `KADEMLIA_K = 20`
    /// distinct subnets) CANNOT inflate the estimate above observed peer counts, defeating the
    /// `.min()` single-Sybil address-grinding attack that previously suppressed DHT announcements
    /// and inflated swarm wave delays!
    pub(super) fn estimate_network_nodes(&self) -> u64 {
        let local = self.identity.local_address;
        let dht_peers = self.peers.dht.all_peers();
        // Keep at most the single closest DHT peer per distinct `/24` IPv4 or `/56` IPv6 subnet.
        let mut closest_bucket_by_subnet: BTreeMap<[u8; 8], usize> = BTreeMap::new();
        for p in &dht_peers {
            let Some(bucket) = xcr_p2p::kademlia_table::bucket_index(&local, &p.address) else {
                continue;
            };
            let subnet_key = match xcr_p2p::canonical_peer_addr(p.socket_addr).ip() {
                std::net::IpAddr::V4(v4) => {
                    let o = v4.octets();
                    [4, o[0], o[1], o[2], 0, 0, 0, 0]
                }
                std::net::IpAddr::V6(v6) => {
                    let o = v6.octets();
                    [6, o[0], o[1], o[2], o[3], o[4], o[5], o[6]]
                }
            };
            closest_bucket_by_subnet
                .entry(subnet_key)
                .and_modify(|prev| {
                    if bucket < *prev {
                        *prev = bucket;
                    }
                })
                .or_insert(bucket);
        }
        let k = xcr_p2p::KADEMLIA_K;
        let kademlia_est = if closest_bucket_by_subnet.len() >= k {
            let mut buckets: Vec<usize> = closest_bucket_by_subnet.into_values().collect();
            buckets.sort_unstable();
            // The k-th closest distinct-subnet peer lies at XOR distance ~2^(kth_bucket), so
            // expected network size is `k * 2^(255 - kth_bucket)` (strictly capped at 2^40).
            let kth_bucket = buckets[k - 1];
            let depth_bits = (255usize.saturating_sub(kth_bucket)) as u32;
            (k as u64).saturating_mul(1u64.checked_shl(depth_bits.min(36)).unwrap_or(u64::MAX))
        } else {
            0
        };
        kademlia_est
            .max(dht_peers.len() as u64)
            .max(self.peers.peers_seen.len() as u64)
            .max(self.peers.sessions.len() as u64)
    }

    /// Merges newly discovered peer `SocketAddr`s (from Mainline DHT or LAN) directly into the
    /// eclipse-hardened [`xcr_p2p::EclipseSafeCandidatePool`] and `self.known_targets` WITHOUT
    /// gating behind the legacy `DiscoveredCandidatePool` or ever mutating `self.cfg.seed_peers`
    /// (`C-1`, `S4-12`). Returns how many new canonical candidates were admitted.
    pub(super) fn absorb_resolved_seeds(&mut self, resolved: &[SocketAddr]) -> usize {
        let mut added = 0usize;
        for &addr in resolved {
            let canonical = xcr_p2p::canonical_peer_addr(addr);
            if !self
                .peers
                .eclipse_pool
                .insert_discovered(canonical, self.peers.actual_bind)
            {
                continue;
            }
            added += 1;
            if self.peers.known_targets.contains(&canonical)
                || (self.peers.known_targets.len() < MAX_KNOWN_TARGETS
                    && peer_subnet_admission_allowed(
                        canonical,
                        &self.peers.known_targets,
                        &self.config.cfg.seed_peers,
                    ))
            {
                self.peers.known_targets.insert(canonical);
            }
        }
        // Blend eclipse-hardened reservoir dial targets (`[S3-13]`) into `known_targets` when room exists.
        if self.peers.known_targets.len() < MAX_KNOWN_TARGETS {
            let entropy = xcr_crypto::os_random_32();
            let room = MAX_KNOWN_TARGETS
                .saturating_sub(self.peers.known_targets.len())
                .min(16);
            for addr in self.peers.eclipse_pool.sample_dial_targets(room, &entropy) {
                if peer_subnet_admission_allowed(
                    addr,
                    &self.peers.known_targets,
                    &self.config.cfg.seed_peers,
                ) {
                    self.peers.known_targets.insert(addr);
                }
            }
        }
        added
    }

    /// Polls any in-flight background LAN + Mainline DHT peer discovery and, when isolated on
    /// `TestnetBeta` or `Mainnet`, triggers a fresh non-blocking discovery refresh at most once
    /// every 30s. Once `sessions.len() >= 16`, skips re-querying DHT unless this node is publicly
    /// reachable (only publicly reachable dyadic announcers periodically re-announce, `S4-01`).
    pub(super) fn poll_peer_discovery_refresh(&mut self) {
        if let Some(rx) = &self.peers.peer_discovery_rx {
            match rx.try_recv() {
                Ok(resolved) => {
                    self.peers.peer_discovery_rx = None;
                    self.absorb_resolved_seeds(&resolved);
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.peers.peer_discovery_rx = None;
                }
                Err(mpsc::TryRecvError::Empty) => return,
            }
        }
        if !matches!(
            self.config.cfg.network,
            NetworkProfile::TestnetBeta | NetworkProfile::Mainnet
        ) {
            return;
        }
        let publicly_reachable = self.peers.nat_detector.is_publicly_reachable();
        let connected_sessions = self.peers.sessions.len();
        if connected_sessions >= DHT_CONNECTED_SKIP_THRESHOLD && !publicly_reachable {
            return;
        }
        let interval = if peers_heard_within(&self.peers.sessions, PEER_ONLINE_WINDOW) > 0 {
            MAINLINE_DHT_REANNOUNCE_INTERVAL
        } else {
            PEER_DISCOVERY_REFRESH_INTERVAL
        };
        if self
            .peers
            .last_peer_discovery_refresh
            .is_some_and(|t| t.elapsed() < interval)
        {
            return;
        }
        if self
            .peers
            .peer_discovery_in_flight
            .swap(true, Ordering::AcqRel)
        {
            return;
        }
        let specs = operator_peer_specs_for_network(self.config.cfg.network);
        let estimated_nodes = self.estimate_network_nodes();
        self.updater
            .swarm_updater
            .set_estimated_network_nodes(estimated_nodes);
        let router_cache_path = Some(self.config.cfg.data_dir.join(xcr_p2p::DHT_ROUTERS_FILE));
        let local_node_id = Hash32(self.identity.local_address.0);
        self.peers.last_peer_discovery_refresh = Some(Instant::now());
        self.peers.peer_discovery_rx = Some(spawn_nonblocking_peer_discovery_refresh(
            self.config.cfg.network,
            local_node_id,
            Some(self.peers.actual_bind.port()),
            publicly_reachable,
            estimated_nodes,
            router_cache_path,
            specs,
            PEER_DISCOVERY_WORKER_TIMEOUT,
            Arc::clone(&self.peers.peer_discovery_in_flight),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_subnet_cap_limits_slash16_ipv4_mapped_ipv6_and_slash32_ipv6_with_loopback_and_seed_exemptions()
     {
        assert_eq!(MAX_PEER_SESSIONS_PER_SUBNET, 4);

        let mut active: BTreeSet<SocketAddr> = BTreeSet::new();
        let seeds: Vec<SocketAddr> = vec![
            "203.0.113.99:9730".parse().unwrap(),
            "[2001:db8:abcd:eeee::9]:9730".parse().unwrap(),
        ];

        // 1. `/24` IPv4 bucket (`203.0.113.0/24`), mixing plain IPv4 and `::ffff:` IPv4-mapped IPv6:
        let v4_same_slash24: [SocketAddr; 5] = [
            "203.0.113.10:9730".parse().unwrap(),
            "203.0.113.11:9730".parse().unwrap(),
            "[::ffff:203.0.113.12]:9730".parse().unwrap(),
            "203.0.113.13:9730".parse().unwrap(),
            "203.0.113.14:9730".parse().unwrap(),
        ];
        for &peer in &v4_same_slash24[..MAX_PEER_SESSIONS_PER_SUBNET] {
            assert!(
                peer_subnet_admission_allowed(peer, &active, &seeds),
                "first 4 sessions in 203.0.113.0/24 must be admitted: {peer}"
            );
            active.insert(xcr_p2p::canonical_peer_addr(peer));
        }
        // 5th session in the same `/24` is refused both as IPv4 and as `::ffff:` IPv4-mapped IPv6:
        assert!(!peer_subnet_admission_allowed(
            v4_same_slash24[4],
            &active,
            &seeds
        ));
        assert!(!peer_subnet_admission_allowed(
            "[::ffff:203.0.113.88]:9730".parse().unwrap(),
            &active,
            &seeds,
        ));
        // Re-admitting an already active canonical peer in the saturated `/24` stays allowed:
        assert!(peer_subnet_admission_allowed(
            "203.0.113.12:9730".parse().unwrap(),
            &active,
            &seeds,
        ));
        // An explicit seed inside the saturated `203.0.113.0/24` bucket is exempt (both v4 and ::ffff:):
        assert!(peer_subnet_admission_allowed(seeds[0], &active, &seeds));
        assert!(peer_subnet_admission_allowed(
            "[::ffff:203.0.113.99]:9730".parse().unwrap(),
            &active,
            &seeds,
        ));
        // A different `/24` (`203.0.114.0/24`) is unaffected:
        assert!(peer_subnet_admission_allowed(
            "203.0.114.1:9730".parse().unwrap(),
            &active,
            &seeds,
        ));

        // 2. `/48` IPv6 bucket (`2001:db8:abcd::/48`, `S4-02`):
        let v6_same_slash48: [SocketAddr; 5] = [
            "[2001:db8:abcd:0001::1]:9730".parse().unwrap(),
            "[2001:db8:abcd:0002::2]:9730".parse().unwrap(),
            "[2001:db8:abcd:0003::3]:9730".parse().unwrap(),
            "[2001:db8:abcd:0004::4]:9730".parse().unwrap(),
            "[2001:db8:abcd:0005::5]:9730".parse().unwrap(),
        ];
        for &peer in &v6_same_slash48[..MAX_PEER_SESSIONS_PER_SUBNET] {
            assert!(peer_subnet_admission_allowed(peer, &active, &seeds));
            active.insert(peer);
        }
        assert!(!peer_subnet_admission_allowed(
            v6_same_slash48[4],
            &active,
            &seeds
        ));
        // Explicit IPv6 seed inside the saturated `/48` is exempt:
        assert!(peer_subnet_admission_allowed(seeds[1], &active, &seeds));
        // Different `/48` (`2001:db8:abce::/48`) is admitted:
        assert!(peer_subnet_admission_allowed(
            "[2001:db8:abce:0001::1]:9730".parse().unwrap(),
            &active,
            &seeds,
        ));

        // 3. Loopback IPv4 (`127.0.0.0/8`) and IPv6 (`[::1]`) are exempt past any count:
        for port in 9800..9820u16 {
            let lo4 = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port);
            let lo6 = SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), port);
            assert!(peer_subnet_admission_allowed(lo4, &active, &seeds));
            active.insert(lo4);
            assert!(peer_subnet_admission_allowed(lo6, &active, &seeds));
            active.insert(lo6);
        }
    }

    #[test]
    fn committee_candidate_filter_caps_known_peer_subnets_and_exempts_loopback() {
        let local_id = Address::from_bytes([0xee; 32]);
        let mut dht = KademliaRoutingTable::new(local_id);
        let sessions = BTreeMap::new();

        let mut candidates = Vec::new();
        // 4 candidates in the same `/24` (`198.51.100.x`, `S4-12`), plus 2 candidates in
        // distinct `/24` subnets (`192.x.1.10`):
        for idx in 0..6u8 {
            let kp = Keypair::from_seed(SignatureScheme::Ed25519, [idx + 1; 32]);
            let addr = kp.address();
            let weight = 1_000 - u64::from(idx) * 10;
            let sock: SocketAddr = if idx < 4 {
                format!("198.51.100.{}:9730", idx + 10).parse().unwrap()
            } else {
                format!("192.{}.1.10:9730", idx + 1).parse().unwrap()
            };
            dht.upsert_peer(PeerDescriptor::new(addr, [idx + 1; 32], sock));
            candidates.push(QuorumMember {
                address: addr,
                public_key: kp.public_key(),
                weight,
                wan_rtt_ms: 40,
            });
        }
        let filtered = filter_committee_candidates_for_known_peers(candidates, &sessions, &dht);
        // Only the top 2 (`MAX_VALIDATORS_PER_SUBNET = 2`) from `198.51.100.0/24` plus the 2 from
        // distinct `192.x.1.0/24` subnets survive (`4` total out of `6`):
        assert_eq!(filtered.len(), 4);
    }

    #[test]
    fn absorb_resolved_seeds_routes_directly_into_eclipse_pool_without_seed_privileges() {
        let dir = std::env::temp_dir().join(format!("xcr_c1_absorb_seeds_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let configured_seed: SocketAddr = "127.0.0.1:19801".parse().unwrap();
        let mut node = build_mesh_node_state(
            MeshPeerConfig {
                network: NetworkProfile::LocalDevnet,
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                data_dir: dir.clone(),
                seed_peers: vec![configured_seed],
                min_quorum_peers: 1,
                epoch_interval: Duration::from_secs(60),
                rules: None,
            },
            None,
        )
        .unwrap();

        // Feed untrusted DHT/LAN-discovered endpoints across the same `/24` and `/48`, plus own bind.
        let dht_peers: Vec<SocketAddr> = vec![
            node.peers.actual_bind,
            "203.0.113.10:9730".parse().unwrap(),
            "203.0.113.11:9730".parse().unwrap(),
            "203.0.113.12:9730".parse().unwrap(),
            "198.51.100.10:9730".parse().unwrap(),
            "[2001:db8:aaaa:0001::1]:9730".parse().unwrap(),
            "[2001:db8:aaaa:0002::2]:9730".parse().unwrap(),
            "[2001:db8:bbbb:0001::1]:9730".parse().unwrap(),
        ];
        let added = node.absorb_resolved_seeds(&dht_peers);
        assert!(
            added >= 2,
            "diverse DHT peers must be admitted directly to EclipseSafeCandidatePool"
        );

        // C-1 invariant: `cfg.seed_peers` stays strictly immutable.
        assert_eq!(node.config.cfg.seed_peers, vec![configured_seed]);
        // Own bind is never admitted.
        assert!(!node.peers.known_targets.contains(&node.peers.actual_bind));
        assert!(
            node.peers
                .known_targets
                .contains(&"203.0.113.10:9730".parse().unwrap())
        );
        // Discovered candidates receive ZERO eviction-protection privileges.
        let dummy_id = Address::from_bytes([0xab; 32]);
        assert!(
            !node.is_protected_session_peer(&"203.0.113.10:9730".parse().unwrap(), &dummy_id),
            "discovered DHT peer must NEVER gain seed eviction protection"
        );
        assert!(
            node.is_protected_session_peer(&configured_seed, &dummy_id),
            "explicit configured seed remains protected"
        );

        drop(node);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wire_peer_admission_table_enforces_subnet_buckets_and_ban_scoring() {
        let seed: SocketAddr = "203.0.113.99:9730".parse().unwrap();
        let mut table = new_peer_admission_table(&[seed]);
        let peer: SocketAddr = "203.0.113.10:9730".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:203.0.113.11]:9730".parse().unwrap();
        assert_eq!(
            wire_subnet_bucket(peer),
            WireSubnetBucket::V4Slash24([203, 0, 113])
        );
        assert_eq!(wire_subnet_bucket(mapped), wire_subnet_bucket(peer));
        assert!(table.try_admit(peer, PeerDirection::Inbound, 10).is_ok());
        let verdict = table.record_misbehavior(peer, DEFAULT_BAN_SCORE_THRESHOLD, 20);
        assert!(matches!(
            verdict,
            xcr_wire_protocol::session_machine::MisbehaviorVerdict::Banned { .. }
        ));
        assert!(table.is_banned(peer, 25));
        assert!(table.try_admit(peer, PeerDirection::Inbound, 25).is_err());
    }
}
