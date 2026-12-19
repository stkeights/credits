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

//! **Alternative Non-IP Transport Drivers (`CLAIM-SAFE-07b`)**.
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - `[P2P-WIRE-FROZEN]`: Frozen pure `XAL1` envelopes, `XRF1` KISS radio fragments, `XDTN`
//!   bundle framing, overlay bridge packet codec, and `XCR.NET.ALT_LINK.V1` MAC tags live in
//!   `xcr_wire_protocol::alt_wire` and are re-exported/delegated here.
//!
//! Pure-`std` drivers for Credits' four non-IP [`TransportLocator`] kinds
//! (`docs/LONG_TERM_SUSTAINABILITY.md` #7):
//!
//! 1. [`OverlayBridgeDriver`] — [`TransportLocator::OverlayPubkeyRoute`] over a non-blocking UDP
//!    bridge socket mapping 32-byte cryptographic overlay public keys to bridge `SocketAddr`s
//!    (`1,200`-byte MTU).
//! 2. [`PacketRadioKissDriver`] — [`TransportLocator::SubGhzLoRa`] (`222`-byte MTU) and
//!    [`TransportLocator::BleLocalMesh`] (`244`-byte MTU) using standard KISS TNC framing
//!    (`FEND`/`FESC`/`TFEND`/`TFESC`) over a non-blocking UDP or TCP TNC bridge with automatic
//!    `XRF1` MTU fragmentation and per-fragment MAC-authenticated reassembly.
//! 3. [`DtnBundleSpoolDriver`] — [`TransportLocator::DelayTolerantBundle`] durable filesystem
//!    store-and-forward spool (`<spool_dir>/{outbox,inbox,delivered}/`) with deterministic `XDTN`
//!    v1 binary bundles, crash-safe writes via `xcr_durable_fs::replace_file_durably`, TTL expiry,
//!    and restart-persistent `bundle_id` deduplication.
//!
//! All four non-IP transports carry authenticated [`AltLinkEnvelope`] (`XAL1`) frames verified
//! with a 16-byte keyed domain MAC (`XCR.NET.ALT_LINK.V1`, constant-time checked via
//! `xcr_crypto::ct_eq_slice`) prior to any fragment buffering or dispatch.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use xcr_crypto::os_random_fill;
use xcr_durable_fs::replace_file_durably;
use xcr_net_socket::bind_dual_stack_udp;
use xcr_primitives::Hash32;

use crate::peer_locator::{MAX_DTN_ENDPOINT_LEN, TransportLocator};
use crate::transport::{canonical_peer_addr, wire_peer_addr};
use xcr_wire_protocol::alt_wire::{
    OVERLAY_BRIDGE_HEADER_LEN, decode_overlay_bridge_packet, encode_overlay_bridge_packet,
};

pub use xcr_wire_protocol::alt_wire::{
    ALT_LINK_MAC_DOMAIN, ALT_LINK_MAC_LEN, ALT_LINK_MAGIC, AltLinkEnvelope, AltMessageClass,
    BLE_MTU, BRIDGE_COMMIT_WIRE_LEN, DEFAULT_DTN_TTL_SECS, DTN_BUNDLE_MAGIC, DTN_BUNDLE_VERSION,
    DTN_MTU, DtnBundle, KISS_DATA_CMD, KISS_FEND, KISS_FESC, KISS_TFEND, KISS_TFESC, KissDecoder,
    LORA_MTU, MAX_ALT_ENVELOPE_PAYLOAD, MAX_RADIO_FRAGMENTS, OVERLAY_MTU, RADIO_FRAG_HEADER_LEN,
    RADIO_FRAG_MAGIC, RadioFragment, compute_alt_link_mac, decode_bridge_commit,
    decode_radio_fragment, derive_overlay_link_key, encode_bridge_commit, encode_radio_fragment,
    is_non_ip_locator, kiss_decode_frame, kiss_encode, non_ip_locator_tag, same_non_ip_kind,
};

/// Maximum route entries cached in [`OverlayBridgeDriver`].
pub const MAX_OVERLAY_ROUTES: usize = 512;
/// Expiry window for incomplete radio fragment reassemblies.
pub const RADIO_REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum concurrent incomplete radio reassemblies kept in memory.
pub const MAX_PENDING_RADIO_REASSEMBLIES: usize = 64;
/// Maximum polls drained in one `poll_recv` tick on a non-blocking socket.
const MAX_RECV_PER_POLL: usize = 64;

/// Uniform non-blocking driver interface implemented by all non-IP transports.
pub trait AltTransportDriver: Send {
    /// This driver's advertised local [`TransportLocator`].
    fn local_locator(&self) -> &TransportLocator;
    /// Maximum single-frame wire unit (bytes) before fragmentation.
    fn mtu(&self) -> usize;
    /// Sends `frame` (typically an encoded [`AltLinkEnvelope`]) to `dest`.
    fn send_to(&mut self, dest: &TransportLocator, frame: &[u8]) -> io::Result<()>;
    /// Non-blockingly drains received frames, returning `(source_locator, frame_bytes)` pairs.
    fn poll_recv(&mut self) -> io::Result<Vec<(TransportLocator, Vec<u8>)>>;
}

/// Splits `frame` into MAC-authenticated `XAL1(Fragment, XRF1)` radio packets, each guaranteed
/// `<= mtu` bytes before KISS framing.
pub fn fragment_for_radio(
    source: &TransportLocator,
    link_key: &[u8; 32],
    mtu: usize,
    message_id: u64,
    frame: &[u8],
) -> io::Result<Vec<Vec<u8>>> {
    xcr_wire_protocol::alt_wire::fragment_for_radio(source, link_key, mtu, message_id, frame)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))
}

struct PendingRadioMessage {
    parts: Vec<Option<Vec<u8>>>,
    received: usize,
    started: Instant,
}

/// Bounded, MAC-gated reassembler for `XRF1` radio fragments (max 32 fragments, 15s expiry).
#[derive(Default)]
pub struct RadioReassembler {
    pending: HashMap<(Vec<u8>, u64), PendingRadioMessage>,
}

impl RadioReassembler {
    /// Verifies `envelope_bytes` under `link_key` and `expected_local` **before** buffering the
    /// `XRF1` fragment. Returns `Some((source_locator, reassembled_frame))` once complete.
    pub fn absorb_authenticated(
        &mut self,
        envelope_bytes: &[u8],
        link_key: &[u8; 32],
        expected_local: &TransportLocator,
        now: Instant,
    ) -> Option<(TransportLocator, Vec<u8>)> {
        let env = AltLinkEnvelope::open_for_kind(envelope_bytes, link_key, expected_local)?;
        if env.class != AltMessageClass::Fragment {
            return None;
        }
        let reassembled = self.absorb_verified_fragment(&env.source, &env.payload, now)?;
        Some((env.source, reassembled))
    }

    /// Absorbs an already MAC-authenticated `XRF1` fragment body from `source`.
    pub fn absorb_verified_fragment(
        &mut self,
        source: &TransportLocator,
        frag_body: &[u8],
        now: Instant,
    ) -> Option<Vec<u8>> {
        let frag = decode_radio_fragment(frag_body)?;
        self.pending
            .retain(|_, p| now.saturating_duration_since(p.started) < RADIO_REASSEMBLY_TIMEOUT);

        let mut source_key = Vec::new();
        if !source.encode_into(&mut source_key) {
            return None;
        }
        let key = (source_key, frag.message_id);
        let count = usize::from(frag.count);
        let index = usize::from(frag.index);

        if !self.pending.contains_key(&key) {
            if self.pending.len() >= MAX_PENDING_RADIO_REASSEMBLIES
                && let Some(oldest_key) = self
                    .pending
                    .iter()
                    .min_by_key(|(_, p)| p.started)
                    .map(|(k, _)| k.clone())
            {
                self.pending.remove(&oldest_key);
            }
            self.pending.insert(
                key.clone(),
                PendingRadioMessage {
                    parts: vec![None; count],
                    received: 0,
                    started: now,
                },
            );
        }

        let entry = self.pending.get_mut(&key)?;
        if entry.parts.len() != count {
            return None;
        }
        if entry.parts[index].is_none() {
            entry.parts[index] = Some(frag.chunk);
            entry.received += 1;
        }
        if entry.received < count {
            return None;
        }
        let done = self.pending.remove(&key)?;
        let total: usize = done
            .parts
            .iter()
            .filter_map(|p| p.as_ref().map(Vec::len))
            .sum();
        if total > MAX_ALT_ENVELOPE_PAYLOAD + 256 {
            return None;
        }
        let mut assembled = Vec::with_capacity(total);
        for part in done.parts {
            assembled.extend_from_slice(&part?);
        }
        Some(assembled)
    }

    /// Number of currently incomplete radio messages buffered.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }
}

/// Driver 1: Cryptographic pubkey-routed overlay bridge (`OverlayPubkeyRoute([u8; 32])`).
///
/// Maps 32-byte overlay public keys to UDP bridge addresses and frames packets as
/// `[dest_pk: 32][src_pk: 32][len: u16 LE][envelope]` with a `1,200`-byte envelope MTU.
pub struct OverlayBridgeDriver {
    local_pk: [u8; 32],
    local_locator: TransportLocator,
    socket: UdpSocket,
    local_bind: SocketAddr,
    peer_routes: BTreeMap<[u8; 32], SocketAddr>,
}

impl OverlayBridgeDriver {
    /// Binds a non-blocking dual-stack UDP bridge socket for `local_pk`.
    pub fn bind(
        local_pk: [u8; 32],
        bind_addr: SocketAddr,
        initial_routes: BTreeMap<[u8; 32], SocketAddr>,
    ) -> io::Result<Self> {
        let socket = bind_dual_stack_udp(bind_addr)?;
        socket.set_nonblocking(true)?;
        let local_bind = socket.local_addr()?;
        let mut peer_routes = BTreeMap::new();
        for (pk, addr) in initial_routes {
            if pk != local_pk && peer_routes.len() < MAX_OVERLAY_ROUTES {
                peer_routes.insert(pk, canonical_peer_addr(addr));
            }
        }
        Ok(Self {
            local_pk,
            local_locator: TransportLocator::OverlayPubkeyRoute(local_pk),
            socket,
            local_bind,
            peer_routes,
        })
    }

    #[inline]
    pub const fn local_pk(&self) -> [u8; 32] {
        self.local_pk
    }

    #[inline]
    pub const fn local_bind(&self) -> SocketAddr {
        self.local_bind
    }

    /// Registers or updates a bridge route mapping `peer_pk -> addr`.
    pub fn add_route(&mut self, peer_pk: [u8; 32], addr: SocketAddr) {
        if peer_pk == self.local_pk {
            return;
        }
        if self.peer_routes.contains_key(&peer_pk) || self.peer_routes.len() < MAX_OVERLAY_ROUTES {
            self.peer_routes.insert(peer_pk, canonical_peer_addr(addr));
        }
    }

    /// Returns the known bridge `SocketAddr` for `peer_pk`, if any.
    pub fn route_for(&self, peer_pk: &[u8; 32]) -> Option<SocketAddr> {
        self.peer_routes.get(peer_pk).copied()
    }

    /// Iterates over all known peer overlay public keys.
    pub fn known_peer_pks(&self) -> Vec<[u8; 32]> {
        self.peer_routes.keys().copied().collect()
    }
}

impl AltTransportDriver for OverlayBridgeDriver {
    fn local_locator(&self) -> &TransportLocator {
        &self.local_locator
    }

    fn mtu(&self) -> usize {
        OVERLAY_MTU
    }

    fn send_to(&mut self, dest: &TransportLocator, frame: &[u8]) -> io::Result<()> {
        let TransportLocator::OverlayPubkeyRoute(dest_pk) = dest else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "OverlayBridgeDriver requires an OverlayPubkeyRoute destination",
            ));
        };
        let packet =
            encode_overlay_bridge_packet(dest_pk, &self.local_pk, frame).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "overlay frame length {} out of bounds (1..={OVERLAY_MTU})",
                        frame.len()
                    ),
                )
            })?;
        let target = self.peer_routes.get(dest_pk).copied().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "no bridge route configured for target overlay pubkey",
            )
        })?;
        let wire_target = wire_peer_addr(self.local_bind.is_ipv6(), target);
        self.socket.send_to(&packet, wire_target)?;
        Ok(())
    }

    fn poll_recv(&mut self) -> io::Result<Vec<(TransportLocator, Vec<u8>)>> {
        let mut out = Vec::new();
        let mut buf = [0u8; OVERLAY_BRIDGE_HEADER_LEN + OVERLAY_MTU + 64];
        for _ in 0..MAX_RECV_PER_POLL {
            match self.socket.recv_from(&mut buf) {
                Ok((len, src_addr)) => {
                    let Some((dest_pk, src_pk, payload)) =
                        decode_overlay_bridge_packet(&buf[..len])
                    else {
                        continue;
                    };
                    if dest_pk != self.local_pk || src_pk == self.local_pk {
                        continue;
                    }
                    self.add_route(src_pk, src_addr);
                    out.push((
                        TransportLocator::OverlayPubkeyRoute(src_pk),
                        payload.to_vec(),
                    ));
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }
}

enum KissLink {
    Udp {
        socket: UdpSocket,
        local_bind: SocketAddr,
        peer_addr: SocketAddr,
    },
    Tcp {
        stream: TcpStream,
    },
}

/// Driver 2: Standard KISS-framed packet radio driver for [`TransportLocator::SubGhzLoRa`]
/// (`222`-byte MTU) and [`TransportLocator::BleLocalMesh`] (`244`-byte MTU).
///
/// Automatically fragments frames exceeding its MTU into MAC-authenticated `XAL1(Fragment, XRF1)`
/// packets, KISS-frames every packet over a non-blocking UDP or TCP TNC bridge, and verifies
/// every inbound frame's 16-byte MAC via `ct_eq_slice` before any reassembly or delivery.
pub struct PacketRadioKissDriver {
    local_locator: TransportLocator,
    mtu: usize,
    link_key: [u8; 32],
    link: KissLink,
    decoder: KissDecoder,
    reassembler: RadioReassembler,
    next_msg_id: u64,
}

impl PacketRadioKissDriver {
    fn radio_mtu_for(locator: &TransportLocator) -> io::Result<usize> {
        match locator {
            TransportLocator::SubGhzLoRa { .. } => Ok(LORA_MTU),
            TransportLocator::BleLocalMesh(_) => Ok(BLE_MTU),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PacketRadioKissDriver supports only SubGhzLoRa and BleLocalMesh locators",
            )),
        }
    }

    fn random_start_id() -> u64 {
        let mut b = [0u8; 8];
        os_random_fill(&mut b);
        u64::from_le_bytes(b)
    }

    /// Binds a non-blocking UDP TNC bridge socket for a LoRa or BLE radio endpoint.
    pub fn bind_udp(
        local_locator: TransportLocator,
        bind_addr: SocketAddr,
        peer_addr: SocketAddr,
        link_key: [u8; 32],
    ) -> io::Result<Self> {
        let mtu = Self::radio_mtu_for(&local_locator)?;
        let socket = bind_dual_stack_udp(bind_addr)?;
        socket.set_nonblocking(true)?;
        let local_bind = socket.local_addr()?;
        Ok(Self {
            local_locator,
            mtu,
            link_key,
            link: KissLink::Udp {
                socket,
                local_bind,
                peer_addr: canonical_peer_addr(peer_addr),
            },
            decoder: KissDecoder::default(),
            reassembler: RadioReassembler::default(),
            next_msg_id: Self::random_start_id(),
        })
    }

    /// Wraps an established TCP TNC bridge stream in non-blocking mode.
    pub fn from_tcp_stream(
        local_locator: TransportLocator,
        stream: TcpStream,
        link_key: [u8; 32],
    ) -> io::Result<Self> {
        let mtu = Self::radio_mtu_for(&local_locator)?;
        stream.set_nonblocking(true)?;
        Ok(Self {
            local_locator,
            mtu,
            link_key,
            link: KissLink::Tcp { stream },
            decoder: KissDecoder::default(),
            reassembler: RadioReassembler::default(),
            next_msg_id: Self::random_start_id(),
        })
    }

    /// Bound local UDP socket address when backed by a UDP TNC bridge.
    pub fn local_bind(&self) -> Option<SocketAddr> {
        match &self.link {
            KissLink::Udp { local_bind, .. } => Some(*local_bind),
            KissLink::Tcp { .. } => None,
        }
    }

    /// Shared 32-byte link authentication key.
    #[inline]
    pub const fn link_key(&self) -> &[u8; 32] {
        &self.link_key
    }

    /// Number of currently incomplete multi-fragment radio messages buffered.
    pub fn pending_reassemblies(&self) -> usize {
        self.reassembler.pending_count()
    }

    fn write_kiss_frame(&mut self, payload: &[u8]) -> io::Result<()> {
        let wire = kiss_encode(payload);
        match &mut self.link {
            KissLink::Udp {
                socket,
                local_bind,
                peer_addr,
            } => {
                let target = wire_peer_addr(local_bind.is_ipv6(), *peer_addr);
                socket.send_to(&wire, target)?;
                Ok(())
            }
            KissLink::Tcp { stream } => {
                let mut written = 0usize;
                while written < wire.len() {
                    match stream.write(&wire[written..]) {
                        Ok(0) => {
                            return Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "TNC TCP stream closed during KISS write",
                            ));
                        }
                        Ok(n) => written += n,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        Err(e) => return Err(e),
                    }
                }
                Ok(())
            }
        }
    }

    fn handle_decoded_kiss_frame(
        &mut self,
        raw: Vec<u8>,
        now: Instant,
        out: &mut Vec<(TransportLocator, Vec<u8>)>,
    ) {
        if raw.len() > self.mtu {
            return;
        }
        // MAC verification runs strictly BEFORE reassembly or dispatch!
        let Some(env) = AltLinkEnvelope::open_for_kind(&raw, &self.link_key, &self.local_locator)
        else {
            return;
        };
        if env.class == AltMessageClass::Fragment {
            if let Some(reassembled) =
                self.reassembler
                    .absorb_verified_fragment(&env.source, &env.payload, now)
            {
                if reassembled.starts_with(&ALT_LINK_MAGIC)
                    && AltLinkEnvelope::open_for_kind(
                        &reassembled,
                        &self.link_key,
                        &self.local_locator,
                    )
                    .is_none()
                {
                    return;
                }
                out.push((env.source, reassembled));
            }
        } else {
            out.push((env.source, raw));
        }
    }
}

impl AltTransportDriver for PacketRadioKissDriver {
    fn local_locator(&self) -> &TransportLocator {
        &self.local_locator
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn send_to(&mut self, dest: &TransportLocator, frame: &[u8]) -> io::Result<()> {
        if !same_non_ip_kind(&self.local_locator, dest) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PacketRadioKissDriver destination locator kind does not match local radio",
            ));
        }
        if frame.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot send empty frame over PacketRadioKissDriver",
            ));
        }
        if frame.len() <= self.mtu {
            return self.write_kiss_frame(frame);
        }
        let msg_id = self.next_msg_id;
        self.next_msg_id = msg_id.wrapping_add(1);
        let frags =
            fragment_for_radio(&self.local_locator, &self.link_key, self.mtu, msg_id, frame)?;
        for frag in frags {
            self.write_kiss_frame(&frag)?;
        }
        Ok(())
    }

    fn poll_recv(&mut self) -> io::Result<Vec<(TransportLocator, Vec<u8>)>> {
        let mut out = Vec::new();
        let now = Instant::now();
        let mut decoded_frames = Vec::new();
        match &mut self.link {
            KissLink::Udp { socket, .. } => {
                let mut buf = [0u8; 2_048];
                for _ in 0..MAX_RECV_PER_POLL {
                    match socket.recv_from(&mut buf) {
                        Ok((len, _)) => {
                            if len == 0 {
                                continue;
                            }
                            let mut dec = KissDecoder::default();
                            decoded_frames.extend(dec.feed(&buf[..len]));
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock
                                    | io::ErrorKind::TimedOut
                                    | io::ErrorKind::ConnectionReset
                            ) =>
                        {
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            KissLink::Tcp { stream } => {
                let mut buf = [0u8; 2_048];
                for _ in 0..MAX_RECV_PER_POLL {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            decoded_frames.extend(self.decoder.feed(&buf[..n]));
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) =>
                        {
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        for raw in decoded_frames {
            self.handle_decoded_kiss_frame(raw, now, &mut out);
        }
        Ok(out)
    }
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in bytes {
        s.push(LUT[(b >> 4) as usize] as char);
        s.push(LUT[(b & 0x0f) as usize] as char);
    }
    s
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Driver 3: Durable filesystem store-and-forward Delay-Tolerant Network bundle spool
/// (`<spool_dir>/{outbox,inbox,delivered}/`).
pub struct DtnBundleSpoolDriver {
    local_locator: TransportLocator,
    endpoint_id: String,
    one_way_light_secs: u32,
    spool_dir: PathBuf,
    link_key: [u8; 32],
    default_ttl_secs: u64,
    delivered_ids: BTreeSet<Hash32>,
}

impl DtnBundleSpoolDriver {
    /// Opens or initializes a durable DTN bundle spool directory and reloads `delivered/`
    /// bundle IDs so restarts never re-deliver already-processed bundles.
    pub fn open(
        local_locator: TransportLocator,
        spool_dir: PathBuf,
        link_key: [u8; 32],
    ) -> io::Result<Self> {
        let (endpoint_id, one_way_light_secs) = match &local_locator {
            TransportLocator::DelayTolerantBundle {
                endpoint_id,
                one_way_light_secs,
            } if !endpoint_id.is_empty() && endpoint_id.len() <= MAX_DTN_ENDPOINT_LEN => {
                (endpoint_id.clone(), *one_way_light_secs)
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "DtnBundleSpoolDriver requires a valid DelayTolerantBundle locator",
                ));
            }
        };
        let outbox = spool_dir.join("outbox");
        let inbox = spool_dir.join("inbox");
        let delivered = spool_dir.join("delivered");
        fs::create_dir_all(&outbox)?;
        fs::create_dir_all(&inbox)?;
        fs::create_dir_all(&delivered)?;

        let mut delivered_ids = BTreeSet::new();
        if let Ok(entries) = fs::read_dir(&delivered) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("xdtn") {
                    continue;
                }
                if let Ok(raw) = fs::read(&path)
                    && let Some(bundle) = DtnBundle::decode(&raw)
                {
                    delivered_ids.insert(bundle.bundle_id);
                }
            }
        }

        Ok(Self {
            local_locator,
            endpoint_id,
            one_way_light_secs,
            spool_dir,
            link_key,
            default_ttl_secs: DEFAULT_DTN_TTL_SECS,
            delivered_ids,
        })
    }

    pub fn spool_dir(&self) -> &Path {
        &self.spool_dir
    }

    pub fn outbox_dir(&self) -> PathBuf {
        self.spool_dir.join("outbox")
    }

    pub fn inbox_dir(&self) -> PathBuf {
        self.spool_dir.join("inbox")
    }

    pub fn delivered_dir(&self) -> PathBuf {
        self.spool_dir.join("delivered")
    }

    #[inline]
    pub const fn link_key(&self) -> &[u8; 32] {
        &self.link_key
    }

    pub fn set_default_ttl_secs(&mut self, ttl_secs: u64) {
        self.default_ttl_secs = ttl_secs;
    }

    /// Number of valid `.xdtn` bundles currently sitting in `outbox/`.
    pub fn outbox_count(&self) -> u32 {
        let Ok(entries) = fs::read_dir(self.outbox_dir()) else {
            return 0;
        };
        entries
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("xdtn"))
            .count() as u32
    }

    /// Number of distinct authenticated bundles recorded in `delivered/`.
    pub fn delivered_count(&self) -> u32 {
        self.delivered_ids.len() as u32
    }

    /// Writes a bundle into `outbox/` with explicit `created_unix` and `ttl_secs`, returning its
    /// deterministic `bundle_id`.
    pub fn send_to_with_timestamps(
        &mut self,
        dest: &TransportLocator,
        frame: &[u8],
        created_unix: u64,
        ttl_secs: u64,
    ) -> io::Result<Hash32> {
        let TransportLocator::DelayTolerantBundle {
            endpoint_id: dest_ep,
            one_way_light_secs: dest_light,
        } = dest
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DtnBundleSpoolDriver requires a DelayTolerantBundle destination",
            ));
        };
        let bundle = DtnBundle::new(
            self.endpoint_id.clone(),
            dest_ep.clone(),
            created_unix,
            ttl_secs,
            self.one_way_light_secs.max(*dest_light),
            frame.to_vec(),
        )
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid DTN endpoint ID or oversized bundle envelope",
            )
        })?;
        let encoded = bundle.encode().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "failed to encode XDTN bundle")
        })?;
        let file_name = format!("{}.xdtn", hex_encode_32(bundle.bundle_id.as_bytes()));
        let path = self.outbox_dir().join(file_name);
        replace_file_durably(&path, &encoded)?;
        Ok(bundle.bundle_id)
    }

    /// Polls `inbox/` at timestamp `now_unix`, purging expired/duplicate bundles, verifying MACs
    /// on incoming `XAL1` envelopes, and durably archiving delivered bundles under `delivered/`.
    pub fn poll_recv_at(&mut self, now_unix: u64) -> io::Result<Vec<(TransportLocator, Vec<u8>)>> {
        let inbox = self.inbox_dir();
        let mut files: Vec<PathBuf> = fs::read_dir(&inbox)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("xdtn"))
            .collect();
        files.sort();

        let mut delivered = Vec::new();
        for path in files {
            let Ok(raw) = fs::read(&path) else {
                continue;
            };
            let Some(bundle) = DtnBundle::decode(&raw) else {
                continue;
            };
            if bundle.is_expired(now_unix) {
                let _ = fs::remove_file(&path);
                continue;
            }
            if bundle.dest_endpoint != self.endpoint_id {
                continue;
            }
            if self.delivered_ids.contains(&bundle.bundle_id) {
                let _ = fs::remove_file(&path);
                continue;
            }
            // Verify MAC BEFORE archiving or returning!
            if AltLinkEnvelope::open_for_kind(
                &bundle.envelope_bytes,
                &self.link_key,
                &self.local_locator,
            )
            .is_none()
            {
                let _ = fs::remove_file(&path);
                continue;
            }
            let delivered_path = self.delivered_dir().join(format!(
                "{}.xdtn",
                hex_encode_32(bundle.bundle_id.as_bytes())
            ));
            replace_file_durably(&delivered_path, &raw)?;
            let _ = fs::remove_file(&path);
            self.delivered_ids.insert(bundle.bundle_id);
            delivered.push((
                TransportLocator::DelayTolerantBundle {
                    endpoint_id: bundle.source_endpoint,
                    one_way_light_secs: bundle.one_way_light_secs,
                },
                bundle.envelope_bytes,
            ));
        }
        Ok(delivered)
    }
}

impl AltTransportDriver for DtnBundleSpoolDriver {
    fn local_locator(&self) -> &TransportLocator {
        &self.local_locator
    }

    fn mtu(&self) -> usize {
        DTN_MTU
    }

    fn send_to(&mut self, dest: &TransportLocator, frame: &[u8]) -> io::Result<()> {
        let now = current_unix_secs();
        self.send_to_with_timestamps(dest, frame, now, self.default_ttl_secs)?;
        Ok(())
    }

    fn poll_recv(&mut self) -> io::Result<Vec<(TransportLocator, Vec<u8>)>> {
        self.poll_recv_at(current_unix_secs())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delay_tolerant_bridge::LocalityBridgeCommit;
    use std::net::TcpListener;
    use std::thread;
    use xcr_primitives::{Amount, EpochId};

    const KEY: [u8; 32] = [0x42; 32];

    fn scratch_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xcr_alt_transport_{label}_{}_{:?}",
            std::process::id(),
            thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_commit() -> LocalityBridgeCommit {
        LocalityBridgeCommit {
            source_zone_id: 1,
            target_zone_id: 2,
            source_epoch: EpochId(42),
            burned_on_source: Amount::from_credits(100).unwrap(),
            claimable_on_target: Amount::from_credits(100).unwrap(),
            stark_state_root: Hash32::from_bytes([0xab; 32]),
        }
    }

    fn wait_recv<D: AltTransportDriver>(driver: &mut D) -> Vec<(TransportLocator, Vec<u8>)> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let items = driver.poll_recv().unwrap();
            if !items.is_empty() {
                return items;
            }
            assert!(Instant::now() < deadline, "timed out waiting for alt frame");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn alt_link_envelope_covers_all_four_non_ip_locators_and_rejects_ip_and_tampering() {
        let non_ip = [
            TransportLocator::OverlayPubkeyRoute([0x11; 32]),
            TransportLocator::SubGhzLoRa {
                freq_khz: 915_000,
                slot: 3,
            },
            TransportLocator::BleLocalMesh([1, 2, 3, 4, 5, 6]),
            TransportLocator::DelayTolerantBundle {
                endpoint_id: "dtn://mars.xcr/relay".to_owned(),
                one_way_light_secs: 740,
            },
        ];

        let commit = sample_commit();
        for loc in &non_ip {
            let sealed_payload = AltLinkEnvelope::seal_payload(loc, &KEY, b"xcr-alt").unwrap();
            let opened = AltLinkEnvelope::open_for_kind(&sealed_payload, &KEY, loc).unwrap();
            assert_eq!(opened.source, *loc);
            assert_eq!(opened.class, AltMessageClass::RawPayload);
            assert_eq!(opened.payload, b"xcr-alt");

            // Flip 1 bit in body and 1 bit in MAC: both rejected.
            let mut bad_mac = sealed_payload.clone();
            let last = bad_mac.len() - 1;
            bad_mac[last] ^= 0x01;
            assert!(AltLinkEnvelope::open(&bad_mac, &KEY).is_none());

            let mut bad_body = sealed_payload.clone();
            bad_body[5] ^= 0x80;
            assert!(AltLinkEnvelope::open(&bad_body, &KEY).is_none());

            // Wrong key rejected.
            assert!(AltLinkEnvelope::open(&sealed_payload, &[0x99; 32]).is_none());

            // LocalityBridgeCommit round-trip + non-conserving commit rejected on both seal and open.
            let sealed_commit = AltLinkEnvelope::seal_bridge_commit(loc, &KEY, &commit).unwrap();
            let opened_commit = AltLinkEnvelope::open_for_kind(&sealed_commit, &KEY, loc).unwrap();
            assert_eq!(opened_commit.bridge_commit(), Some(commit));

            let bad_commit = LocalityBridgeCommit {
                claimable_on_target: Amount::from_credits(101).unwrap(),
                ..commit
            };
            assert!(AltLinkEnvelope::seal_bridge_commit(loc, &KEY, &bad_commit).is_none());
            let raw_bad_env = AltLinkEnvelope {
                source: loc.clone(),
                class: AltMessageClass::LocalityBridgeCommit,
                payload: encode_bridge_commit(&bad_commit).to_vec(),
            }
            .seal_unchecked_commit(&KEY)
            .unwrap();
            assert!(
                AltLinkEnvelope::open(&raw_bad_env, &KEY).is_none(),
                "non-conserving bridge commit must be rejected even with valid MAC"
            );

            // PeerLocatorRecord class round-trip.
            let rec_env = AltLinkEnvelope::seal_peer_locator_record(loc, &KEY, b"rec").unwrap();
            let rec_open = AltLinkEnvelope::open_for_kind(&rec_env, &KEY, loc).unwrap();
            assert_eq!(rec_open.class, AltMessageClass::PeerLocatorRecord);
            assert_eq!(rec_open.payload, b"rec");
        }

        // Cross-kind mismatch rejected.
        let lora_env = AltLinkEnvelope::seal_payload(&non_ip[1], &KEY, b"hi").unwrap();
        assert!(AltLinkEnvelope::open_for_kind(&lora_env, &KEY, &non_ip[2]).is_none());

        // IPv4 / IPv6 locators rejected by AltLinkEnvelope.
        let ipv4 = TransportLocator::UdpIpv4 {
            ip: [127, 0, 0, 1],
            port: 9400,
        };
        let ipv6 = TransportLocator::UdpIpv6 {
            ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            port: 9400,
        };
        assert!(AltLinkEnvelope::seal_payload(&ipv4, &KEY, b"nope").is_none());
        assert!(AltLinkEnvelope::seal_payload(&ipv6, &KEY, b"nope").is_none());
    }

    #[test]
    fn kiss_framing_escapes_fend_and_fesc_and_rejects_corrupt_escapes() {
        let payload = vec![
            0x00, KISS_FEND, 0x11, KISS_FESC, 0x22, KISS_TFEND, KISS_TFESC, KISS_FEND, KISS_FESC,
        ];
        let encoded = kiss_encode(&payload);
        assert_eq!(encoded[0], KISS_FEND);
        assert_eq!(encoded[1], KISS_DATA_CMD);
        assert_eq!(*encoded.last().unwrap(), KISS_FEND);
        // No unescaped FEND inside the frame body.
        assert!(!encoded[1..encoded.len() - 1].contains(&KISS_FEND));
        assert_eq!(kiss_decode_frame(&encoded), Some(payload.clone()));

        // Streaming decoder handles split chunks, extra FENDs, and non-data TNC command frames.
        let mut stream = Vec::new();
        stream.push(KISS_FEND);
        // Non-data TXDELAY command (port 0, cmd 1) must be ignored.
        stream.extend_from_slice(&[KISS_FEND, 0x01, 0x50, KISS_FEND]);
        stream.extend_from_slice(&encoded);
        stream.extend_from_slice(&kiss_encode(b"second"));

        let mut dec = KissDecoder::default();
        let mut out = Vec::new();
        for chunk in stream.chunks(3) {
            out.extend(dec.feed(chunk));
        }
        assert_eq!(out, vec![payload, b"second".to_vec()]);

        // Invalid escape sequence (FESC followed by 0x01) is discarded cleanly.
        let bad = vec![KISS_FEND, KISS_DATA_CMD, KISS_FESC, 0x01, KISS_FEND];
        assert!(kiss_decode_frame(&bad).is_none());
    }

    #[test]
    fn overlay_bridge_driver_delivers_authenticated_envelopes_and_rejects_wrong_dest() {
        let pk_a = [0xaa; 32];
        let pk_b = [0xbb; 32];
        let bind_zero: SocketAddr = "127.0.0.1:0".parse().unwrap();

        let mut drv_b = OverlayBridgeDriver::bind(pk_b, bind_zero, BTreeMap::new()).unwrap();
        let mut routes_a = BTreeMap::new();
        routes_a.insert(pk_b, drv_b.local_bind());
        let mut drv_a = OverlayBridgeDriver::bind(pk_a, bind_zero, routes_a).unwrap();

        let key = derive_overlay_link_key(&pk_a, &pk_b);
        assert_eq!(key, derive_overlay_link_key(&pk_b, &pk_a));

        let env = AltLinkEnvelope::seal_payload(drv_a.local_locator(), &key, b"overlay-msg")
            .expect("seal");
        drv_a.send_to(drv_b.local_locator(), &env).unwrap();

        let received = wait_recv(&mut drv_b);
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].0, TransportLocator::OverlayPubkeyRoute(pk_a));
        let opened = AltLinkEnvelope::open_for_kind(&received[0].1, &key, drv_b.local_locator())
            .expect("MAC valid");
        assert_eq!(opened.payload, b"overlay-msg");

        // B dynamically learned A's bridge address and can reply directly.
        let reply = AltLinkEnvelope::seal_payload(drv_b.local_locator(), &key, b"overlay-reply")
            .expect("seal reply");
        drv_b.send_to(drv_a.local_locator(), &reply).unwrap();
        let rx_a = wait_recv(&mut drv_a);
        assert_eq!(rx_a.len(), 1);
        assert_eq!(rx_a[0].0, TransportLocator::OverlayPubkeyRoute(pk_b));

        // Packet addressed to a wrong dest_pk is silently ignored.
        let raw_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut wrong_dest = Vec::new();
        wrong_dest.extend_from_slice(&[0xcc; 32]);
        wrong_dest.extend_from_slice(&pk_a);
        wrong_dest.extend_from_slice(&(env.len() as u16).to_le_bytes());
        wrong_dest.extend_from_slice(&env);
        raw_sock.send_to(&wrong_dest, drv_b.local_bind()).unwrap();
        thread::sleep(Duration::from_millis(20));
        assert!(drv_b.poll_recv().unwrap().is_empty());
    }

    #[test]
    fn packet_radio_kiss_lora_and_ble_round_trip_multi_fragment_and_reject_tampering() {
        for (loc_a, loc_b, expected_mtu) in [
            (
                TransportLocator::SubGhzLoRa {
                    freq_khz: 915_000,
                    slot: 1,
                },
                TransportLocator::SubGhzLoRa {
                    freq_khz: 915_000,
                    slot: 2,
                },
                LORA_MTU,
            ),
            (
                TransportLocator::BleLocalMesh([0x10, 0x20, 0x30, 0x40, 0x50, 0x61]),
                TransportLocator::BleLocalMesh([0x10, 0x20, 0x30, 0x40, 0x50, 0x62]),
                BLE_MTU,
            ),
        ] {
            // Reserve two ephemeral loopback ports first so each side knows the other's TNC address.
            let probe_a = UdpSocket::bind("127.0.0.1:0").unwrap();
            let probe_b = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr_a = probe_a.local_addr().unwrap();
            let addr_b = probe_b.local_addr().unwrap();
            drop((probe_a, probe_b));

            let mut drv_a =
                PacketRadioKissDriver::bind_udp(loc_a.clone(), addr_a, addr_b, KEY).unwrap();
            let mut drv_b =
                PacketRadioKissDriver::bind_udp(loc_b.clone(), addr_b, addr_a, KEY).unwrap();
            assert_eq!(drv_a.mtu(), expected_mtu);
            assert_eq!(drv_b.mtu(), expected_mtu);

            // 1. Multi-fragment payload containing KISS special bytes (0xC0, 0xDB) exceeding MTU (~700B).
            let mut big_payload = vec![0u8; 700];
            for (i, b) in big_payload.iter_mut().enumerate() {
                *b = match i % 7 {
                    0 => KISS_FEND,
                    1 => KISS_FESC,
                    2 => KISS_TFEND,
                    3 => KISS_TFESC,
                    _ => (i % 251) as u8,
                };
            }
            let big_env = AltLinkEnvelope::seal_payload(&loc_a, &KEY, &big_payload).unwrap();
            assert!(big_env.len() > expected_mtu);

            // Verify every fragment stays strictly <= MTU before KISS framing.
            let check_frags = fragment_for_radio(&loc_a, &KEY, expected_mtu, 77, &big_env).unwrap();
            assert!(check_frags.len() >= 3);
            assert!(check_frags.iter().all(|f| f.len() <= expected_mtu));

            // Inject tampered fragment + tampered single frame BEFORE real send: neither may buffer or deliver!
            let attacker = UdpSocket::bind("127.0.0.1:0").unwrap();
            let mut bad_frag = check_frags[0].clone();
            let last = bad_frag.len() - 1;
            bad_frag[last] ^= 0xff;
            attacker.send_to(&kiss_encode(&bad_frag), addr_b).unwrap();

            let mut bad_single = AltLinkEnvelope::seal_payload(&loc_a, &KEY, b"forged").unwrap();
            bad_single[6] ^= 0x55;
            attacker.send_to(&kiss_encode(&bad_single), addr_b).unwrap();

            thread::sleep(Duration::from_millis(25));
            assert!(drv_b.poll_recv().unwrap().is_empty());
            assert_eq!(
                drv_b.pending_reassemblies(),
                0,
                "tampered fragment must be rejected before buffering"
            );

            // Real multi-fragment send & authenticated reassembly.
            drv_a.send_to(&loc_b, &big_env).unwrap();
            let rx = wait_recv(&mut drv_b);
            assert_eq!(rx.len(), 1);
            assert_eq!(rx[0].0, loc_a);
            let opened = AltLinkEnvelope::open_for_kind(&rx[0].1, &KEY, &loc_b).unwrap();
            assert_eq!(opened.payload, big_payload);
            assert_eq!(drv_b.pending_reassemblies(), 0);
        }

        // Verify RadioReassembler 15-second expiry.
        let loc = TransportLocator::SubGhzLoRa {
            freq_khz: 868_000,
            slot: 1,
        };
        let env = AltLinkEnvelope::seal_payload(&loc, &KEY, &[0x33; 500]).unwrap();
        let frags = fragment_for_radio(&loc, &KEY, LORA_MTU, 999, &env).unwrap();
        let mut r = RadioReassembler::default();
        let t0 = Instant::now();
        assert!(r.absorb_authenticated(&frags[0], &KEY, &loc, t0).is_none());
        assert_eq!(r.pending_count(), 1);
        let t_expired = t0 + RADIO_REASSEMBLY_TIMEOUT + Duration::from_secs(1);
        // Feeding another fragment after 15s evicts the stale entry first.
        let frags2 = fragment_for_radio(&loc, &KEY, LORA_MTU, 1000, &env).unwrap();
        assert!(
            r.absorb_authenticated(&frags2[0], &KEY, &loc, t_expired)
                .is_none()
        );
        assert_eq!(r.pending_count(), 1);

        // Verify TCP TNC bridge mode round-trip.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(tcp_addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        let mut tx_drv = PacketRadioKissDriver::from_tcp_stream(loc.clone(), client, KEY).unwrap();
        let mut rx_drv = PacketRadioKissDriver::from_tcp_stream(loc.clone(), server, KEY).unwrap();
        let tcp_env = AltLinkEnvelope::seal_payload(&loc, &KEY, &[0x7a; 450]).unwrap();
        tx_drv.send_to(&loc, &tcp_env).unwrap();
        let rx_tcp = wait_recv(&mut rx_drv);
        assert_eq!(rx_tcp.len(), 1);
        assert_eq!(
            AltLinkEnvelope::open_for_kind(&rx_tcp[0].1, &KEY, &loc)
                .unwrap()
                .payload,
            vec![0x7a; 450]
        );
    }

    #[test]
    fn dtn_bundle_spool_persists_across_restart_dedups_and_enforces_ttl_expiry() {
        let base = scratch_dir("dtn_spool");
        let loc_earth = TransportLocator::DelayTolerantBundle {
            endpoint_id: "dtn://earth.xcr/gateway".to_owned(),
            one_way_light_secs: 1,
        };
        let loc_mars = TransportLocator::DelayTolerantBundle {
            endpoint_id: "dtn://mars-olympus.xcr/gateway".to_owned(),
            one_way_light_secs: 740,
        };

        let mut earth =
            DtnBundleSpoolDriver::open(loc_earth.clone(), base.join("earth"), KEY).unwrap();
        let mut mars =
            DtnBundleSpoolDriver::open(loc_mars.clone(), base.join("mars"), KEY).unwrap();

        let commit = sample_commit();
        let env = AltLinkEnvelope::seal_bridge_commit(&loc_earth, &KEY, &commit).unwrap();

        // 1. Valid bundle written durably to Earth outbox, courier-copied to Mars inbox.
        let now = 1_750_000_000u64;
        let bundle_id = earth
            .send_to_with_timestamps(&loc_mars, &env, now, 3_600)
            .unwrap();
        assert_eq!(earth.outbox_count(), 1);

        let bundle_file = format!("{}.xdtn", hex_encode_32(bundle_id.as_bytes()));
        let outbox_path = earth.outbox_dir().join(&bundle_file);
        let inbox_path = mars.inbox_dir().join(&bundle_file);
        fs::copy(&outbox_path, &inbox_path).unwrap();

        let rx = mars.poll_recv_at(now + 740).unwrap();
        assert_eq!(rx.len(), 1);
        assert_eq!(
            rx[0].0,
            TransportLocator::DelayTolerantBundle {
                endpoint_id: "dtn://earth.xcr/gateway".to_owned(),
                one_way_light_secs: 740,
            }
        );
        let opened = AltLinkEnvelope::open_for_kind(&rx[0].1, &KEY, &loc_mars).unwrap();
        assert_eq!(opened.bridge_commit(), Some(commit));
        assert_eq!(mars.delivered_count(), 1);
        assert!(!inbox_path.exists());

        // 2. Restart Mars DTN spool driver and replay the exact same bundle into inbox: deduplicated!
        drop(mars);
        let mut mars_restarted =
            DtnBundleSpoolDriver::open(loc_mars.clone(), base.join("mars"), KEY).unwrap();
        assert_eq!(mars_restarted.delivered_count(), 1);
        fs::copy(&outbox_path, &inbox_path).unwrap();
        assert!(mars_restarted.poll_recv_at(now + 800).unwrap().is_empty());
        assert_eq!(mars_restarted.delivered_count(), 1);

        // 3. Expired bundle is purged without delivery.
        let exp_id = earth
            .send_to_with_timestamps(&loc_mars, &env, now - 10_000, 60)
            .unwrap();
        let exp_name = format!("{}.xdtn", hex_encode_32(exp_id.as_bytes()));
        fs::copy(
            earth.outbox_dir().join(&exp_name),
            mars_restarted.inbox_dir().join(&exp_name),
        )
        .unwrap();
        assert!(mars_restarted.poll_recv_at(now).unwrap().is_empty());
        assert!(!mars_restarted.inbox_dir().join(&exp_name).exists());
        assert_eq!(mars_restarted.delivered_count(), 1);

        // 4. Tampered MAC inside an otherwise valid XDTN bundle is rejected without delivery.
        let mut tampered_env = env.clone();
        let last = tampered_env.len() - 1;
        tampered_env[last] ^= 0x01;
        let bad_id = earth
            .send_to_with_timestamps(&loc_mars, &tampered_env, now + 5, 3_600)
            .unwrap();
        let bad_name = format!("{}.xdtn", hex_encode_32(bad_id.as_bytes()));
        fs::copy(
            earth.outbox_dir().join(&bad_name),
            mars_restarted.inbox_dir().join(&bad_name),
        )
        .unwrap();
        assert!(mars_restarted.poll_recv_at(now + 10).unwrap().is_empty());
        assert_eq!(mars_restarted.delivered_count(), 1);

        let _ = fs::remove_dir_all(&base);
    }
}
