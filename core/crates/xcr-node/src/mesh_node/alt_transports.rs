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

//! **Alternative Non-IP Transports Manager (`CLAIM-SAFE-07b`)**.
//!
//! Self-contained manager wired into `NodeState` to operate optional Overlay (`OverlayPubkeyRoute`),
//! KISS-framed packet radio (`SubGhzLoRa` / `BleLocalMesh`), and filesystem store-and-forward DTN
//! (`DelayTolerantBundle`) transports configured in `<data_dir>/alt_transports.txt`, together with
//! a bounded peer locator directory (512 peers) and crash-safe persistent bridge nullifier log
//! (`<data_dir>/dtn_bridge_nullifiers.bin`).
//!
//! Post-launch change impact (see `docs/POST_LAUNCH_CHANGE_BOUNDARIES.md`):
//! - Pure frozen `XBN1` bridge nullifier persistence codec delegates to `xcr_state::disk_formats`;
//!   local transport drivers, socket/spool I/O, and locator book orchestration remain here.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use xcr_durable_fs::replace_file_durably;
use xcr_p2p::alt_transport::{
    AltLinkEnvelope, AltMessageClass, AltTransportDriver, DtnBundleSpoolDriver,
    OverlayBridgeDriver, PacketRadioKissDriver, decode_bridge_commit, is_non_ip_locator,
};
use xcr_p2p::peer_locator::MAX_LOCATORS_PER_PEER;
use xcr_p2p::rpc::{
    MAX_LOCALITY_STATUS_MESSAGE_BYTES, MAX_LOCALITY_TARGET_LOCATOR_BYTES,
    MAX_TRANSPORT_LOCATOR_RECORD_BYTES, MAX_TRANSPORT_LOCATORS_REPLY,
};
use xcr_p2p::{LocalityBridgeCommit, MultiTransportPeerRecord, TransportLocator};
use xcr_primitives::{Address, Hash32};
pub use xcr_state::disk_formats::DTN_BRIDGE_NULLIFIERS_FILE;
use xcr_state::disk_formats::{
    BRIDGE_NULLIFIER_KIND_DELIVERED, BRIDGE_NULLIFIER_KIND_SUBMITTED, MAX_BRIDGE_NULLIFIERS,
    decode_bridge_nullifiers_strict, encode_bridge_nullifiers,
};

/// Optional per-node configuration file listing alternative transport drivers.
pub const ALT_TRANSPORTS_CONFIG_FILE: &str = "alt_transports.txt";
/// Maximum peer records retained in the multi-transport locator book (excluding self).
pub const MAX_LOCATOR_BOOK_PEERS: usize = 512;
/// Maximum raw relayed payloads retained in memory for diagnostics/tests.
pub const MAX_RECORDED_ALT_PAYLOADS: usize = 256;
/// Cadence for periodic peer locator announcements over configured Overlay/LoRa/BLE links.
const ALT_LOCATOR_ANNOUNCE_INTERVAL: Duration = Duration::from_secs(1);

/// Authenticated event drained by [`AltTransportManager::poll_inbound`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AltInboundEvent {
    /// Authenticated opaque payload relayed over Overlay, LoRa, BLE, or DTN.
    RawPayload {
        source: TransportLocator,
        payload: Vec<u8>,
    },
    /// Conservation-checked, replay-free, durably recorded [`LocalityBridgeCommit`].
    LocalityBridgeCommit {
        source: TransportLocator,
        commit: LocalityBridgeCommit,
        nullifier: Hash32,
    },
    /// Validated [`MultiTransportPeerRecord`] learned over an alternative transport link.
    PeerLocatorRecord {
        source: TransportLocator,
        record: MultiTransportPeerRecord,
        record_bytes: Vec<u8>,
        newly_updated: bool,
    },
}

struct OverlaySlot {
    driver: OverlayBridgeDriver,
}

/// Manages optional non-IP transports, the multi-locator peer book, and DTN bridge nullifiers.
pub struct AltTransportManager {
    data_dir: PathBuf,
    node_address: Address,
    udp_bind: SocketAddr,
    overlay: Option<OverlaySlot>,
    lora_drivers: Vec<PacketRadioKissDriver>,
    ble_drivers: Vec<PacketRadioKissDriver>,
    dtn_drivers: Vec<DtnBundleSpoolDriver>,
    locator_book: BTreeMap<Address, Vec<u8>>,
    locator_order: VecDeque<Address>,
    bridge_nullifiers: BTreeMap<Hash32, u8>,
    delivered_payloads: Vec<Vec<u8>>,
    last_alt_announce: Option<Instant>,
}

impl AltTransportManager {
    /// Loads optional `<data_dir>/alt_transports.txt` drivers and durable
    /// `<data_dir>/dtn_bridge_nullifiers.bin` state for a mesh node.
    ///
    /// Supported config lines (blank lines and `#` comments ignored):
    /// - `overlay <pk_hex> <bind> [peer_pk=addr,...] key=<key_hex>` (explicit non-zero 256-bit secret required)
    /// - `lora <freq_khz> <slot> <bind_addr> <peer_addr> <key_hex>`
    /// - `ble <mac_hex> <bind_addr> <peer_addr> <key_hex>`
    /// - `dtn <endpoint_id> <light_secs> <spool_dir> <key_hex>`
    ///
    /// Fails closed (`io::ErrorKind::InvalidData`) if `<data_dir>/dtn_bridge_nullifiers.bin`
    /// exists on disk and fails strict authenticated decoding (`06 HIGH-04`).
    pub fn load_for_node(
        data_dir: &Path,
        node_address: Address,
        udp_bind: SocketAddr,
    ) -> io::Result<Self> {
        let bridge_nullifiers = load_nullifiers_strict(&data_dir.join(DTN_BRIDGE_NULLIFIERS_FILE))?;
        let mut mgr = Self {
            data_dir: data_dir.to_path_buf(),
            node_address,
            udp_bind,
            overlay: None,
            lora_drivers: Vec::new(),
            ble_drivers: Vec::new(),
            dtn_drivers: Vec::new(),
            locator_book: BTreeMap::new(),
            locator_order: VecDeque::new(),
            bridge_nullifiers,
            delivered_payloads: Vec::new(),
            last_alt_announce: None,
        };

        let cfg_path = data_dir.join(ALT_TRANSPORTS_CONFIG_FILE);
        if let Ok(text) = fs::read_to_string(&cfg_path) {
            for raw_line in text.lines() {
                let line = raw_line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                mgr.parse_config_line(line);
            }
        }
        Ok(mgr)
    }

    fn parse_config_line(&mut self, line: &str) {
        let mut parts = line.split_whitespace();
        let Some(kind) = parts.next() else {
            return;
        };
        match kind {
            "overlay" => self.parse_overlay_line(parts),
            "lora" => self.parse_lora_line(parts),
            "ble" => self.parse_ble_line(parts),
            "dtn" => self.parse_dtn_line(line),
            _ => {}
        }
    }

    fn parse_overlay_line<'a>(&mut self, mut parts: impl Iterator<Item = &'a str>) {
        let Some(pk_hex) = parts.next() else {
            return;
        };
        let Some(bind_str) = parts.next() else {
            return;
        };
        let (Some(pk), Ok(bind_addr)) = (parse_hex_32(pk_hex), bind_str.parse::<SocketAddr>())
        else {
            return;
        };
        let mut routes = BTreeMap::new();
        let mut explicit_key = None;
        for token in parts {
            if let Some(khex) = token.strip_prefix("key=") {
                if let Some(k) = parse_hex_32(khex) {
                    explicit_key = Some(k);
                }
                continue;
            }
            for item in token.split(',') {
                let item = item.trim();
                if item.is_empty() {
                    continue;
                }
                if let Some((peer_hex, addr_str)) = item.split_once('=')
                    && let (Some(peer_pk), Ok(addr)) =
                        (parse_hex_32(peer_hex), addr_str.parse::<SocketAddr>())
                {
                    routes.insert(peer_pk, addr);
                }
            }
        }
        // Security invariant (`C-26c`, `10 F-01`): NEVER derive overlay MAC keys from public keys
        // alone. Require an explicit non-zero 256-bit `key=<hex>` pre-shared secret.
        let Some(shared_secret) = explicit_key.filter(|k| *k != [0u8; 32]) else {
            crate::logging::log_event(
                crate::logging::LogLevel::Error,
                "alt-transport",
                "refusing overlay config without explicit non-zero key=<64-hex>",
            );
            return;
        };
        if let Ok(driver) = OverlayBridgeDriver::bind(pk, bind_addr, routes, shared_secret) {
            self.overlay = Some(OverlaySlot { driver });
        }
    }

    fn parse_lora_line<'a>(&mut self, mut parts: impl Iterator<Item = &'a str>) {
        let (Some(freq_s), Some(slot_s), Some(bind_s), Some(peer_s), Some(key_s)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return;
        };
        let (Ok(freq_khz), Ok(slot), Ok(bind_addr), Ok(peer_addr), Some(key)) = (
            freq_s.parse::<u32>(),
            slot_s.parse::<u16>(),
            bind_s.parse::<SocketAddr>(),
            peer_s.parse::<SocketAddr>(),
            parse_hex_32(key_s),
        ) else {
            return;
        };
        let loc = TransportLocator::SubGhzLoRa { freq_khz, slot };
        if let Ok(driver) = PacketRadioKissDriver::bind_udp(loc, bind_addr, peer_addr, key) {
            self.lora_drivers.push(driver);
        }
    }

    fn parse_ble_line<'a>(&mut self, mut parts: impl Iterator<Item = &'a str>) {
        let (Some(mac_s), Some(bind_s), Some(peer_s), Some(key_s)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return;
        };
        let (Some(mac), Ok(bind_addr), Ok(peer_addr), Some(key)) = (
            parse_hex_6(mac_s),
            bind_s.parse::<SocketAddr>(),
            peer_s.parse::<SocketAddr>(),
            parse_hex_32(key_s),
        ) else {
            return;
        };
        let loc = TransportLocator::BleLocalMesh(mac);
        if let Ok(driver) = PacketRadioKissDriver::bind_udp(loc, bind_addr, peer_addr, key) {
            self.ble_drivers.push(driver);
        }
    }

    fn parse_dtn_line(&mut self, line: &str) {
        // Parse `dtn <endpoint_id> <light_secs> <spool_dir> <key_hex>` allowing spaces in `<spool_dir>`.
        let Some(rest) = line.strip_prefix("dtn").map(str::trim_start) else {
            return;
        };
        let Some((endpoint_id, rest)) = split_first_ws(rest) else {
            return;
        };
        let Some((light_str, rest)) = split_first_ws(rest) else {
            return;
        };
        let Some((spool_raw, key_hex)) = split_last_ws(rest) else {
            return;
        };
        let (Ok(one_way_light_secs), Some(key)) = (light_str.parse::<u32>(), parse_hex_32(key_hex))
        else {
            return;
        };
        let spool_trimmed = spool_raw.trim();
        if spool_trimmed.is_empty() {
            return;
        }
        let spool_path = {
            let p = PathBuf::from(spool_trimmed);
            if p.is_absolute() {
                p
            } else {
                self.data_dir.join(p)
            }
        };
        let loc = TransportLocator::DelayTolerantBundle {
            endpoint_id: endpoint_id.to_owned(),
            one_way_light_secs,
        };
        if let Ok(driver) = DtnBundleSpoolDriver::open(loc, spool_path, key) {
            self.dtn_drivers.push(driver);
        }
    }

    /// Returns `true` if at least one non-IP driver (`overlay`, `lora`, `ble`, or `dtn`) is active.
    pub fn has_alt_drivers(&self) -> bool {
        self.overlay.is_some()
            || !self.lora_drivers.is_empty()
            || !self.ble_drivers.is_empty()
            || !self.dtn_drivers.is_empty()
    }

    /// All locators advertised by this node (its UDP bind followed by configured alt locators).
    pub fn local_locators(&self) -> Vec<TransportLocator> {
        let mut locators = Vec::with_capacity(MAX_LOCATORS_PER_PEER);
        match self.udp_bind {
            SocketAddr::V4(v4) => locators.push(TransportLocator::UdpIpv4 {
                ip: v4.ip().octets(),
                port: v4.port(),
            }),
            SocketAddr::V6(v6) => locators.push(TransportLocator::UdpIpv6 {
                ip: v6.ip().octets(),
                port: v6.port(),
            }),
        }
        if let Some(ov) = &self.overlay
            && locators.len() < MAX_LOCATORS_PER_PEER
        {
            locators.push(ov.driver.local_locator().clone());
        }
        for drv in &self.lora_drivers {
            if locators.len() < MAX_LOCATORS_PER_PEER {
                locators.push(drv.local_locator().clone());
            }
        }
        for drv in &self.ble_drivers {
            if locators.len() < MAX_LOCATORS_PER_PEER {
                locators.push(drv.local_locator().clone());
            }
        }
        for drv in &self.dtn_drivers {
            if locators.len() < MAX_LOCATORS_PER_PEER {
                locators.push(drv.local_locator().clone());
            }
        }
        locators
    }

    /// Serialized [`MultiTransportPeerRecord`] containing this node's UDP bind and all configured
    /// alternative transport locators.
    pub fn local_record_bytes(&self) -> Vec<u8> {
        let rec = MultiTransportPeerRecord {
            node_address: self.node_address,
            locators: self.local_locators(),
        };
        rec.to_bytes().unwrap_or_default()
    }

    /// Validates and records a peer's serialized [`MultiTransportPeerRecord`] in the 512-peer book,
    /// optionally enforcing that `rec.node_address` matches `expected_sender` (`HI-24`: prevents
    /// any authenticated peer from poisoning or spoofing another peer's transport locators).
    ///
    /// Returns `true` iff the record is valid and inserted or updated a remote peer entry.
    pub fn handle_announce_locators_from(
        &mut self,
        record_bytes: &[u8],
        expected_sender: Option<Address>,
    ) -> bool {
        if record_bytes.is_empty() || record_bytes.len() > MAX_TRANSPORT_LOCATOR_RECORD_BYTES {
            return false;
        }
        let Some(rec) = MultiTransportPeerRecord::from_bytes(record_bytes) else {
            return false;
        };
        if rec.node_address == self.node_address {
            return false;
        }
        if let Some(expected) = expected_sender
            && rec.node_address != expected
        {
            return false;
        }
        if self
            .locator_book
            .get(&rec.node_address)
            .is_some_and(|existing| existing.as_slice() == record_bytes)
        {
            return false;
        }
        if !self.locator_book.contains_key(&rec.node_address) {
            while self.locator_book.len() >= MAX_LOCATOR_BOOK_PEERS {
                if let Some(oldest) = self.locator_order.pop_front() {
                    self.locator_book.remove(&oldest);
                } else {
                    break;
                }
            }
            self.locator_order.push_back(rec.node_address);
        }
        self.locator_book
            .insert(rec.node_address, record_bytes.to_vec());
        true
    }

    /// Validates and records a peer's serialized [`MultiTransportPeerRecord`] in the 512-peer book.
    ///
    /// Returns `true` iff the record is valid and inserted or updated a remote peer entry.
    pub fn handle_announce_locators(&mut self, record_bytes: &[u8]) -> bool {
        self.handle_announce_locators_from(record_bytes, None)
    }

    /// Returns serialized [`MultiTransportPeerRecord`]s matching `filter_node` (or this node plus
    /// known peers up to `MAX_TRANSPORT_LOCATORS_REPLY = 32` when `filter_node` is `None`).
    pub fn get_locators_bytes(&self, filter_node: Option<Address>) -> Vec<Vec<u8>> {
        if let Some(target) = filter_node {
            if target == self.node_address {
                let own = self.local_record_bytes();
                return if !own.is_empty() && own.len() <= MAX_TRANSPORT_LOCATOR_RECORD_BYTES {
                    vec![own]
                } else {
                    Vec::new()
                };
            }
            return self
                .locator_book
                .get(&target)
                .filter(|b| !b.is_empty() && b.len() <= MAX_TRANSPORT_LOCATOR_RECORD_BYTES)
                .cloned()
                .into_iter()
                .collect();
        }
        let mut out = Vec::new();
        let own = self.local_record_bytes();
        if !own.is_empty() && own.len() <= MAX_TRANSPORT_LOCATOR_RECORD_BYTES {
            out.push(own);
        }
        for (addr, rec) in &self.locator_book {
            if out.len() >= MAX_TRANSPORT_LOCATORS_REPLY {
                break;
            }
            if *addr != self.node_address
                && !rec.is_empty()
                && rec.len() <= MAX_TRANSPORT_LOCATOR_RECORD_BYTES
            {
                out.push(rec.clone());
            }
        }
        out
    }

    /// Number of remote peer records currently stored in the locator book.
    #[cfg(test)]
    pub fn peer_locator_count(&self) -> usize {
        self.locator_book.len()
    }

    /// Number of pending `.xdtn` bundles across all configured DTN spool outboxes.
    pub fn pending_outbox_count(&self) -> u64 {
        self.dtn_drivers
            .iter()
            .map(|d| u64::from(d.outbox_count()))
            .fold(0u64, u64::saturating_add)
    }

    /// Number of distinct [`LocalityBridgeCommit`] nullifiers durably accepted inbound.
    pub fn delivered_bridge_count(&self) -> u64 {
        self.bridge_nullifiers
            .values()
            .filter(|&&k| k == BRIDGE_NULLIFIER_KIND_DELIVERED)
            .count() as u64
    }

    /// Periodically announces this node's [`MultiTransportPeerRecord`] over configured Overlay,
    /// LoRa, and BLE links so alt-transport peers discover each other even without UDP peering.
    fn maybe_announce_over_alt_links(&mut self, now: Instant) {
        if self
            .last_alt_announce
            .is_some_and(|at| now.saturating_duration_since(at) < ALT_LOCATOR_ANNOUNCE_INTERVAL)
        {
            return;
        }
        if self.overlay.is_none() && self.lora_drivers.is_empty() && self.ble_drivers.is_empty() {
            return;
        }
        self.last_alt_announce = Some(now);
        let record_bytes = self.local_record_bytes();
        if record_bytes.is_empty() {
            return;
        }

        if let Some(ov) = &mut self.overlay {
            let local_loc = ov.driver.local_locator().clone();
            let peers = ov.driver.known_peer_pks();
            for peer_pk in peers {
                let Some(key) = ov.driver.link_key_for_peer(&peer_pk) else {
                    continue;
                };
                if let Some(env) =
                    AltLinkEnvelope::seal_peer_locator_record(&local_loc, &key, &record_bytes)
                {
                    let _ = ov
                        .driver
                        .send_to(&TransportLocator::OverlayPubkeyRoute(peer_pk), &env);
                }
            }
        }
        for drv in &mut self.lora_drivers {
            let local_loc = drv.local_locator().clone();
            let key = *drv.link_key();
            if let Some(env) =
                AltLinkEnvelope::seal_peer_locator_record(&local_loc, &key, &record_bytes)
            {
                let _ = drv.send_to(&local_loc, &env);
            }
        }
        for drv in &mut self.ble_drivers {
            let local_loc = drv.local_locator().clone();
            let key = *drv.link_key();
            if let Some(env) =
                AltLinkEnvelope::seal_peer_locator_record(&local_loc, &key, &record_bytes)
            {
                let _ = drv.send_to(&local_loc, &env);
            }
        }
    }

    /// Non-blockingly drains all active alternative transport drivers, verifies every
    /// [`AltLinkEnvelope`] MAC, updates the bounded locator book, validates & durably persists
    /// [`LocalityBridgeCommit`] nullifiers before accepting, and returns inbound events.
    pub fn poll_inbound(&mut self) -> Vec<AltInboundEvent> {
        if !self.has_alt_drivers() {
            return Vec::new();
        }
        let now = Instant::now();
        self.maybe_announce_over_alt_links(now);

        let mut verified_envelopes = Vec::new();

        if let Some(ov) = &mut self.overlay
            && let Ok(frames) = ov.driver.poll_recv()
        {
            let local_loc = ov.driver.local_locator().clone();
            for (src, raw) in frames {
                let TransportLocator::OverlayPubkeyRoute(src_pk) = src else {
                    continue;
                };
                let Some(key) = ov.driver.link_key_for_peer(&src_pk) else {
                    continue;
                };
                if let Some(env) = AltLinkEnvelope::open_for_kind(&raw, &key, &local_loc)
                    && env.source == src
                {
                    verified_envelopes.push(env);
                }
            }
        }

        for drv in &mut self.lora_drivers {
            let local_loc = drv.local_locator().clone();
            let key = *drv.link_key();
            if let Ok(frames) = drv.poll_recv() {
                for (_src, raw) in frames {
                    if let Some(env) = AltLinkEnvelope::open_for_kind(&raw, &key, &local_loc) {
                        verified_envelopes.push(env);
                    }
                }
            }
        }

        for drv in &mut self.ble_drivers {
            let local_loc = drv.local_locator().clone();
            let key = *drv.link_key();
            if let Ok(frames) = drv.poll_recv() {
                for (_src, raw) in frames {
                    if let Some(env) = AltLinkEnvelope::open_for_kind(&raw, &key, &local_loc) {
                        verified_envelopes.push(env);
                    }
                }
            }
        }

        for drv in &mut self.dtn_drivers {
            let local_loc = drv.local_locator().clone();
            let key = *drv.link_key();
            if let Ok(frames) = drv.poll_recv() {
                for (_src, raw) in frames {
                    if let Some(env) = AltLinkEnvelope::open_for_kind(&raw, &key, &local_loc) {
                        verified_envelopes.push(env);
                    }
                }
            }
        }

        let mut events = Vec::new();
        for env in verified_envelopes {
            match env.class {
                AltMessageClass::RawPayload => {
                    if self.delivered_payloads.len() >= MAX_RECORDED_ALT_PAYLOADS {
                        self.delivered_payloads.remove(0);
                    }
                    self.delivered_payloads.push(env.payload.clone());
                    events.push(AltInboundEvent::RawPayload {
                        source: env.source,
                        payload: env.payload,
                    });
                }
                AltMessageClass::PeerLocatorRecord => {
                    if let Some(record) = MultiTransportPeerRecord::from_bytes(&env.payload) {
                        let newly_updated = self.handle_announce_locators(&env.payload);
                        events.push(AltInboundEvent::PeerLocatorRecord {
                            source: env.source,
                            record,
                            record_bytes: env.payload,
                            newly_updated,
                        });
                    }
                }
                AltMessageClass::LocalityBridgeCommit => {
                    let Some(commit) = decode_bridge_commit(&env.payload) else {
                        continue;
                    };
                    if !commit.is_conservation_valid() {
                        continue;
                    }
                    let nullifier = commit.bridge_nullifier();
                    if self.bridge_nullifiers.contains_key(&nullifier) {
                        continue;
                    }
                    // Durably persist nullifier BEFORE accepting so a crash can never cause replay!
                    if self
                        .record_nullifier_durably(nullifier, BRIDGE_NULLIFIER_KIND_DELIVERED)
                        .is_err()
                    {
                        continue;
                    }
                    events.push(AltInboundEvent::LocalityBridgeCommit {
                        source: env.source,
                        commit,
                        nullifier,
                    });
                }
                AltMessageClass::Fragment => {}
            }
        }
        events
    }

    /// Validates, deduplicates, and dispatches a [`LocalityBridgeCommit`] to `target_locator_bytes`
    /// over the matching DTN, Overlay, LoRa, or BLE driver.
    ///
    /// Returns `(accepted, nullifier, pending_outbox, delivered_count, message)` matching
    /// `NodeRpcResponse::LocalityBridgeStatus`.
    pub fn submit_locality_bridge_commit(
        &mut self,
        commit: LocalityBridgeCommit,
        target_locator_bytes: &[u8],
    ) -> (bool, Hash32, u64, u64, String) {
        let nullifier = commit.bridge_nullifier();
        if !commit.is_conservation_valid() {
            return (
                false,
                nullifier,
                self.pending_outbox_count(),
                self.delivered_bridge_count(),
                truncate_status_msg("rejected: locality bridge commit failed conservation check"),
            );
        }
        if self.bridge_nullifiers.contains_key(&nullifier) {
            return (
                false,
                nullifier,
                self.pending_outbox_count(),
                self.delivered_bridge_count(),
                truncate_status_msg("rejected: locality bridge commit nullifier already recorded"),
            );
        }
        if target_locator_bytes.is_empty()
            || target_locator_bytes.len() > MAX_LOCALITY_TARGET_LOCATOR_BYTES
        {
            return (
                false,
                nullifier,
                self.pending_outbox_count(),
                self.delivered_bridge_count(),
                truncate_status_msg("rejected: invalid target locator byte length"),
            );
        }
        let mut pos = 0usize;
        let Some(target) = TransportLocator::decode_from(target_locator_bytes, &mut pos) else {
            return (
                false,
                nullifier,
                self.pending_outbox_count(),
                self.delivered_bridge_count(),
                truncate_status_msg("rejected: malformed target TransportLocator"),
            );
        };
        if pos != target_locator_bytes.len() || !is_non_ip_locator(&target) {
            return (
                false,
                nullifier,
                self.pending_outbox_count(),
                self.delivered_bridge_count(),
                truncate_status_msg(
                    "rejected: target locator must be a single valid non-IP TransportLocator",
                ),
            );
        }

        let dispatch_res = self.dispatch_bridge_commit(&target, &commit);
        if let Err(err) = dispatch_res {
            return (
                false,
                nullifier,
                self.pending_outbox_count(),
                self.delivered_bridge_count(),
                truncate_status_msg(&format!("rejected: dispatch failed ({err})")),
            );
        }

        if let Err(err) = self.record_nullifier_durably(nullifier, BRIDGE_NULLIFIER_KIND_SUBMITTED)
        {
            return (
                false,
                nullifier,
                self.pending_outbox_count(),
                self.delivered_bridge_count(),
                truncate_status_msg(&format!("rejected: nullifier persistence failed ({err})")),
            );
        }

        (
            true,
            nullifier,
            self.pending_outbox_count(),
            self.delivered_bridge_count(),
            truncate_status_msg("accepted: locality bridge commit dispatched"),
        )
    }

    fn dispatch_bridge_commit(
        &mut self,
        target: &TransportLocator,
        commit: &LocalityBridgeCommit,
    ) -> io::Result<()> {
        match target {
            TransportLocator::DelayTolerantBundle { .. } => {
                let drv = self.dtn_drivers.first_mut().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "no DTN spool driver configured")
                })?;
                let env = AltLinkEnvelope::seal_bridge_commit(
                    drv.local_locator(),
                    drv.link_key(),
                    commit,
                )
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "failed to seal DTN bridge commit",
                    )
                })?;
                drv.send_to(target, &env)
            }
            TransportLocator::OverlayPubkeyRoute(dest_pk) => {
                let ov = self.overlay.as_mut().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "no overlay driver configured")
                })?;
                let key = ov.driver.link_key_for_peer(dest_pk).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "no authenticated overlay link key for destination peer",
                    )
                })?;
                let env =
                    AltLinkEnvelope::seal_bridge_commit(ov.driver.local_locator(), &key, commit)
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "failed to seal overlay bridge commit",
                            )
                        })?;
                ov.driver.send_to(target, &env)
            }
            TransportLocator::SubGhzLoRa { .. } => {
                let drv = self.lora_drivers.first_mut().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "no LoRa radio driver configured")
                })?;
                let env = AltLinkEnvelope::seal_bridge_commit(
                    drv.local_locator(),
                    drv.link_key(),
                    commit,
                )
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "failed to seal LoRa bridge commit",
                    )
                })?;
                drv.send_to(target, &env)
            }
            TransportLocator::BleLocalMesh(_) => {
                let drv = self.ble_drivers.first_mut().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "no BLE radio driver configured")
                })?;
                let env = AltLinkEnvelope::seal_bridge_commit(
                    drv.local_locator(),
                    drv.link_key(),
                    commit,
                )
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "failed to seal BLE bridge commit",
                    )
                })?;
                drv.send_to(target, &env)
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsupported bridge destination locator",
            )),
        }
    }

    /// Queries the status of a [`LocalityBridgeCommit`] by its `nullifier`.
    ///
    /// Returns `(accepted, nullifier, pending_outbox, delivered_count, message)` matching
    /// `NodeRpcResponse::LocalityBridgeStatus`.
    pub fn bridge_status(&self, nullifier: Hash32) -> (bool, Hash32, u64, u64, String) {
        let pending_outbox = self.pending_outbox_count();
        let delivered_count = self.delivered_bridge_count();
        match self.bridge_nullifiers.get(&nullifier).copied() {
            Some(BRIDGE_NULLIFIER_KIND_DELIVERED) => (
                true,
                nullifier,
                pending_outbox,
                delivered_count,
                truncate_status_msg("delivered"),
            ),
            Some(BRIDGE_NULLIFIER_KIND_SUBMITTED) => (
                true,
                nullifier,
                pending_outbox,
                delivered_count,
                truncate_status_msg("submitted"),
            ),
            _ => (
                false,
                nullifier,
                pending_outbox,
                delivered_count,
                truncate_status_msg("unknown locality bridge nullifier"),
            ),
        }
    }

    /// Sends an authenticated `RawPayload` over the matching Overlay, LoRa, or BLE driver.
    #[cfg(test)]
    pub fn send_overlay_or_radio_payload(
        &mut self,
        dest: &TransportLocator,
        payload: &[u8],
    ) -> io::Result<()> {
        match dest {
            TransportLocator::OverlayPubkeyRoute(dest_pk) => {
                let ov = self.overlay.as_mut().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "no overlay driver configured")
                })?;
                let key = ov.driver.link_key_for_peer(dest_pk).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "no authenticated overlay link key for destination peer",
                    )
                })?;
                let env = AltLinkEnvelope::seal_payload(ov.driver.local_locator(), &key, payload)
                    .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid overlay payload length",
                    )
                })?;
                ov.driver.send_to(dest, &env)
            }
            TransportLocator::SubGhzLoRa { .. } => {
                let drv = self.lora_drivers.first_mut().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "no LoRa radio driver configured")
                })?;
                let env =
                    AltLinkEnvelope::seal_payload(drv.local_locator(), drv.link_key(), payload)
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "invalid LoRa payload length",
                            )
                        })?;
                drv.send_to(dest, &env)
            }
            TransportLocator::BleLocalMesh(_) => {
                let drv = self.ble_drivers.first_mut().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "no BLE radio driver configured")
                })?;
                let env =
                    AltLinkEnvelope::seal_payload(drv.local_locator(), drv.link_key(), payload)
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "invalid BLE payload length",
                            )
                        })?;
                drv.send_to(dest, &env)
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "send_overlay_or_radio_payload requires OverlayPubkeyRoute, SubGhzLoRa, or BleLocalMesh",
            )),
        }
    }

    /// Authenticated raw payloads delivered over alternative transports (bounded to 256).
    #[cfg(test)]
    pub fn delivered_payloads(&self) -> &[Vec<u8>] {
        &self.delivered_payloads
    }

    fn record_nullifier_durably(&mut self, nullifier: Hash32, kind: u8) -> io::Result<()> {
        if self.bridge_nullifiers.len() >= MAX_BRIDGE_NULLIFIERS
            && !self.bridge_nullifiers.contains_key(&nullifier)
        {
            return Err(io::Error::other("locality bridge nullifier table full"));
        }
        let previous = self.bridge_nullifiers.insert(nullifier, kind);
        let path = self.data_dir.join(DTN_BRIDGE_NULLIFIERS_FILE);
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let encoded = encode_bridge_nullifiers(&self.bridge_nullifiers);
        if let Err(err) = replace_file_durably(&path, &encoded) {
            match previous {
                Some(old) => {
                    self.bridge_nullifiers.insert(nullifier, old);
                }
                None => {
                    self.bridge_nullifiers.remove(&nullifier);
                }
            }
            return Err(err);
        }
        Ok(())
    }
}

fn truncate_status_msg(msg: &str) -> String {
    if msg.len() <= MAX_LOCALITY_STATUS_MESSAGE_BYTES {
        return msg.to_owned();
    }
    let mut end = MAX_LOCALITY_STATUS_MESSAGE_BYTES;
    while end > 0 && !msg.is_char_boundary(end) {
        end -= 1;
    }
    msg[..end].to_owned()
}

fn load_nullifiers_strict(path: &Path) -> io::Result<BTreeMap<Hash32, u8>> {
    let raw = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(e),
    };
    decode_bridge_nullifiers_strict(&raw).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("corrupt bridge nullifier log {}: {err}", path.display()),
        )
    })
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_32(s: &str) -> Option<[u8; 32]> {
    let raw = s.trim().as_bytes();
    if raw.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (hex_nibble(raw[2 * i])? << 4) | hex_nibble(raw[2 * i + 1])?;
    }
    Some(out)
}

fn parse_hex_6(s: &str) -> Option<[u8; 6]> {
    let cleaned: Vec<u8> = s
        .trim()
        .bytes()
        .filter(|&b| b != b':' && b != b'-')
        .collect();
    if cleaned.len() != 12 {
        return None;
    }
    let mut out = [0u8; 6];
    for i in 0..6 {
        out[i] = (hex_nibble(cleaned[2 * i])? << 4) | hex_nibble(cleaned[2 * i + 1])?;
    }
    Some(out)
}

fn split_first_ws(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    let idx = s.find(char::is_whitespace)?;
    Some((&s[..idx], s[idx..].trim_start()))
}

fn split_last_ws(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_end();
    let idx = s.rfind(char::is_whitespace)?;
    Some((s[..idx].trim_end(), &s[idx + 1..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::thread;
    use xcr_primitives::{Amount, EpochId};

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xcr_alt_mgr_{name}_{}_{:?}",
            std::process::id(),
            thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn reserve_pair() -> (SocketAddr, SocketAddr) {
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        let pair = (a.local_addr().unwrap(), b.local_addr().unwrap());
        drop((a, b));
        pair
    }

    fn hex32(b: u8) -> String {
        format!("{b:02x}").repeat(32)
    }

    fn encode_loc(loc: &TransportLocator) -> Vec<u8> {
        let mut v = Vec::new();
        assert!(loc.encode_into(&mut v));
        v
    }

    #[test]
    fn alt_manager_overlay_lora_ble_and_dtn_end_to_end() {
        let base = scratch("e2e");
        let dir_a = base.join("a");
        let dir_b = base.join("b");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(&dir_b).unwrap();

        let (ov_a, ov_b) = reserve_pair();
        let (lora_a, lora_b) = reserve_pair();
        let (ble_a, ble_b) = reserve_pair();
        let pk_a_hex = hex32(0x11);
        let pk_b_hex = hex32(0x22);
        let overlay_key = hex32(0x99);
        let radio_key = hex32(0x33);
        let dtn_key = hex32(0x44);

        let spool_a = base.join("spool a"); // intentional space in path!
        let spool_b = base.join("spool b");

        fs::write(
            dir_a.join(ALT_TRANSPORTS_CONFIG_FILE),
            format!(
                "# Node A alt transports\n\
                 overlay {pk_a_hex} {ov_a} {pk_b_hex}={ov_b} key={overlay_key}\n\
                 lora 915000 1 {lora_a} {lora_b} {radio_key}\n\
                 ble 01:02:03:04:05:06 {ble_a} {ble_b} {radio_key}\n\
                 dtn dtn://earth.xcr/a 740 {} {dtn_key}\n",
                spool_a.display()
            ),
        )
        .unwrap();
        fs::write(
            dir_b.join(ALT_TRANSPORTS_CONFIG_FILE),
            format!(
                "overlay {pk_b_hex} {ov_b} {pk_a_hex}={ov_a} key={overlay_key}\n\
                 lora 915000 2 {lora_b} {lora_a} {radio_key}\n\
                 ble 010203040507 {ble_b} {ble_a} {radio_key}\n\
                 dtn dtn://mars.xcr/b 740 {} {dtn_key}\n",
                spool_b.display()
            ),
        )
        .unwrap();

        let addr_a = Address::from_bytes([0xa1; 32]);
        let addr_b = Address::from_bytes([0xb2; 32]);
        let mut mgr_a =
            AltTransportManager::load_for_node(&dir_a, addr_a, "127.0.0.1:9401".parse().unwrap())
                .unwrap();
        let mut mgr_b =
            AltTransportManager::load_for_node(&dir_b, addr_b, "127.0.0.1:9402".parse().unwrap())
                .unwrap();

        assert!(mgr_a.has_alt_drivers());
        assert_eq!(mgr_a.local_locators().len(), 5);

        // 1. Automatic locator announcements cross Overlay/LoRa/BLE.
        mgr_a.poll_inbound();
        thread::sleep(Duration::from_millis(30));
        let _events = mgr_b.poll_inbound();
        let b_known_a = mgr_b.get_locators_bytes(Some(addr_a));
        assert_eq!(b_known_a.len(), 1);
        let rec_a = MultiTransportPeerRecord::from_bytes(&b_known_a[0]).unwrap();
        assert!(
            rec_a
                .locators
                .contains(&TransportLocator::OverlayPubkeyRoute([0x11; 32]))
        );

        // 2. Overlay + multi-fragment LoRa + multi-fragment BLE payloads.
        mgr_a
            .send_overlay_or_radio_payload(
                &TransportLocator::OverlayPubkeyRoute([0x22; 32]),
                b"hello-overlay",
            )
            .unwrap();
        let lora_big = vec![0x5a; 480];
        mgr_a
            .send_overlay_or_radio_payload(
                &TransportLocator::SubGhzLoRa {
                    freq_khz: 915_000,
                    slot: 2,
                },
                &lora_big,
            )
            .unwrap();
        let ble_big = vec![0x6b; 510];
        mgr_a
            .send_overlay_or_radio_payload(
                &TransportLocator::BleLocalMesh([1, 2, 3, 4, 5, 7]),
                &ble_big,
            )
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        while mgr_b.delivered_payloads().len() < 3 {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for alt payloads"
            );
            mgr_b.poll_inbound();
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            mgr_b
                .delivered_payloads()
                .contains(&b"hello-overlay".to_vec())
        );
        assert!(mgr_b.delivered_payloads().contains(&lora_big));
        assert!(mgr_b.delivered_payloads().contains(&ble_big));

        // 3. DTN LocalityBridgeCommit conservation, courier transfer, restart persistence, replay rejection.
        let target_mars = TransportLocator::DelayTolerantBundle {
            endpoint_id: "dtn://mars.xcr/b".to_owned(),
            one_way_light_secs: 740,
        };
        let target_bytes = encode_loc(&target_mars);

        let bad_commit = LocalityBridgeCommit {
            source_zone_id: 1,
            target_zone_id: 2,
            source_epoch: EpochId(9),
            burned_on_source: Amount::from_credits(10).unwrap(),
            claimable_on_target: Amount::from_credits(11).unwrap(),
            stark_state_root: Hash32::from_bytes([0xee; 32]),
        };
        let (ok, _, pending, _, _) = mgr_a.submit_locality_bridge_commit(bad_commit, &target_bytes);
        assert!(!ok);
        assert_eq!(pending, 0);

        let good_commit = LocalityBridgeCommit {
            source_zone_id: 1,
            target_zone_id: 2,
            source_epoch: EpochId(9),
            burned_on_source: Amount::from_credits(10).unwrap(),
            claimable_on_target: Amount::from_credits(10).unwrap(),
            stark_state_root: Hash32::from_bytes([0xee; 32]),
        };
        let (ok, nullifier, pending, delivered, _) =
            mgr_a.submit_locality_bridge_commit(good_commit, &target_bytes);
        assert!(ok);
        assert_eq!(nullifier, good_commit.bridge_nullifier());
        assert_eq!(pending, 1);
        assert_eq!(delivered, 0);

        // Replay on sender rejected.
        let (replay_ok, _, _, _, _) =
            mgr_a.submit_locality_bridge_commit(good_commit, &target_bytes);
        assert!(!replay_ok);

        // Courier copies outbox/*.xdtn -> inbox/
        for entry in fs::read_dir(spool_a.join("outbox")).unwrap() {
            let entry = entry.unwrap();
            fs::copy(entry.path(), spool_b.join("inbox").join(entry.file_name())).unwrap();
        }
        let dtn_events = mgr_b.poll_inbound();
        assert!(dtn_events.iter().any(|e| matches!(
            e,
            AltInboundEvent::LocalityBridgeCommit { nullifier: n, .. } if *n == nullifier
        )));
        let (b_ok, b_null, _, b_del, _) = mgr_b.bridge_status(nullifier);
        assert!(b_ok);
        assert_eq!(b_null, nullifier);
        assert_eq!(b_del, 1);

        // Restart Node B manager: nullifier & delivered count persist; replay rejected.
        drop(mgr_b);
        let mut mgr_b2 =
            AltTransportManager::load_for_node(&dir_b, addr_b, "127.0.0.1:9402".parse().unwrap())
                .unwrap();
        let (b2_ok, _, _, b2_del, _) = mgr_b2.bridge_status(nullifier);
        assert!(b2_ok);
        assert_eq!(b2_del, 1);
        let (b2_replay, _, _, _, _) =
            mgr_b2.submit_locality_bridge_commit(good_commit, &target_bytes);
        assert!(!b2_replay);

        // 4. Locator book cap (512 peers) and RPC reply cap (32 records).
        for i in 0..600u32 {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&i.to_le_bytes());
            b[31] = 0x77;
            let rec = MultiTransportPeerRecord {
                node_address: Address::from_bytes(b),
                locators: vec![TransportLocator::OverlayPubkeyRoute(b)],
            };
            assert!(mgr_b2.handle_announce_locators(&rec.to_bytes().unwrap()));
        }
        assert_eq!(mgr_b2.peer_locator_count(), MAX_LOCATOR_BOOK_PEERS);
        assert_eq!(
            mgr_b2.get_locators_bytes(None).len(),
            MAX_TRANSPORT_LOCATORS_REPLY
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn overlay_rejects_missing_or_zero_key_and_corrupt_bridge_nullifiers_fail_closed() {
        let base = scratch("overlay_strict");
        let (ov_a, ov_b) = reserve_pair();
        let pk_a_hex = hex32(0x11);
        let pk_b_hex = hex32(0x22);
        let zero_key = hex32(0x00);

        // 1. Overlay without `key=` MUST be rejected (never pubkey-only MAC).
        fs::write(
            base.join(ALT_TRANSPORTS_CONFIG_FILE),
            format!("overlay {pk_a_hex} {ov_a} {pk_b_hex}={ov_b}\n"),
        )
        .unwrap();
        let mgr_missing = AltTransportManager::load_for_node(
            &base,
            Address::from_bytes([0x11; 32]),
            "127.0.0.1:9411".parse().unwrap(),
        )
        .unwrap();
        assert!(
            !mgr_missing.has_alt_drivers(),
            "overlay without explicit key=<hex> must be refused"
        );

        // 2. Overlay with all-zero `key=` MUST be rejected.
        fs::write(
            base.join(ALT_TRANSPORTS_CONFIG_FILE),
            format!("overlay {pk_a_hex} {ov_a} {pk_b_hex}={ov_b} key={zero_key}\n"),
        )
        .unwrap();
        let mgr_zero = AltTransportManager::load_for_node(
            &base,
            Address::from_bytes([0x11; 32]),
            "127.0.0.1:9411".parse().unwrap(),
        )
        .unwrap();
        assert!(
            !mgr_zero.has_alt_drivers(),
            "overlay with all-zero key must be refused"
        );

        // 3. Corrupt `dtn_bridge_nullifiers.bin` MUST fail closed (`06 HIGH-04`).
        fs::write(base.join(DTN_BRIDGE_NULLIFIERS_FILE), b"corrupt-xbn1").unwrap();
        let err = AltTransportManager::load_for_node(
            &base,
            Address::from_bytes([0x11; 32]),
            "127.0.0.1:9411".parse().unwrap(),
        )
        .err()
        .expect("corrupt bridge nullifier log must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let _ = fs::remove_dir_all(&base);
    }
}
