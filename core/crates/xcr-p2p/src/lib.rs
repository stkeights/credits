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
//! Peer-to-peer networking (`xcr-p2p`): the connection a node opens and keeps.
//!
//! UDP datagrams (`XQ02`), the Kademlia DHT, NAT traversal, the encrypted peer
//! handshake, Bitcoin genesis header fetching, and the wallet's request caller.
//!
//! The formats of the messages they carry are in `xcr-net-protocol` (rules layer); they are re-exported
//! here under their old paths, so `xcr_p2p::p2p::P2pMessage` and `xcr_p2p::NodeRpcRequest` still
//! work.

pub mod alt_transport;
pub mod btc_genesis_fetch;
pub mod delay_tolerant_bridge;
pub mod discovery;
pub mod handshake;
pub mod kademlia_table;
pub mod loopback_link;
pub mod mainline_dht;
pub mod nat_detector;
pub mod partition_mode;
pub mod peer_locator;
pub mod rpc;
pub mod sketch_reconcile;
pub mod transport;
pub mod wallet_peers;

mod release_probe;

pub use release_probe::release_probe;
#[cfg(test)]
use xcr_wire_protocol::wire_test_kit;

pub use xcr_wire_protocol::{
    ChannelTag, RelayReceipt, WIRE_MAGIC, WIRE_VERSION, WireFrame, p2p, rpc_family, rpc_guardian,
    rpc_inheritance, rpc_key_rotation, rpc_node_update, rpc_vault,
};

pub use alt_transport::{
    ALT_LINK_MAC_DOMAIN, ALT_LINK_MAC_LEN, ALT_LINK_MAGIC, AltLinkEnvelope, AltMessageClass,
    AltTransportDriver, BLE_MTU, BRIDGE_COMMIT_WIRE_LEN, DEFAULT_DTN_TTL_SECS, DTN_BUNDLE_MAGIC,
    DTN_BUNDLE_VERSION, DTN_MTU, DtnBundle, DtnBundleSpoolDriver, KISS_DATA_CMD, KISS_FEND,
    KISS_FESC, KISS_TFEND, KISS_TFESC, KissDecoder, LORA_MTU, MAX_ALT_ENVELOPE_PAYLOAD,
    MAX_OVERLAY_ROUTES, MAX_PENDING_RADIO_REASSEMBLIES, MAX_RADIO_FRAGMENTS, OVERLAY_MTU,
    OverlayBridgeDriver, PacketRadioKissDriver, RADIO_FRAG_HEADER_LEN, RADIO_FRAG_MAGIC,
    RADIO_REASSEMBLY_TIMEOUT, RadioFragment, RadioReassembler, compute_alt_link_mac,
    decode_bridge_commit, decode_radio_fragment, derive_overlay_link_key, encode_bridge_commit,
    encode_radio_fragment, fragment_for_radio, is_non_ip_locator, kiss_decode_frame, kiss_encode,
    non_ip_locator_tag, same_non_ip_kind,
};
pub use delay_tolerant_bridge::LocalityBridgeCommit;
pub use discovery::{
    HolePunchPlan, HolePunchRelay, KrpcDecodedResponse, LAN_RENDEZVOUS_MAGIC,
    LAN_RENDEZVOUS_MULTICAST_IPV4, LAN_RENDEZVOUS_PORT, LanRendezvousBeacon, LanRendezvousFrame,
    MainlineDhtNode, MainlineDhtNode6, PUBLIC_MAINLINE_DHT_ROUTERS, SECONDS_PER_UTC_DAY,
    active_rendezvous_info_hashes, decode_krpc_peers_and_nodes, discover_via_public_mainline_dht,
    encode_announce_peer, encode_find_node, encode_get_peers, encode_get_peers_response,
    encode_get_peers_response_v6, is_lan_or_loopback_ip, query_mainline_dht_endpoints,
    rendezvous_info_hash,
};
pub use handshake::{
    INBOUND_HANDSHAKE_TTL, InboundHandshakes, MAX_INBOUND_HANDSHAKES, MAX_INBOUND_HANDSHAKES_PER_IP,
};
pub use kademlia_table::{
    KademliaRoutingTable, PeerDescriptor, is_public_ip, network_range, varied_sample, xor_distance,
};
pub use loopback_link::{LoopbackEndpoint, LoopbackMessage};
pub use mainline_dht::{
    MAINLINE_DHT_ROUTERS, find_and_announce_mainline_dht_peers, network_dht_infohash,
};
pub use nat_detector::{NatDetector, NatTopology};
pub use p2p::{
    GOSSIP_SKETCH_KIND_CONTRACT_OPS, GOSSIP_SKETCH_KIND_SHARES, MAX_EPOCH_SEAL_SHARES,
    MAX_GOSSIP_SKETCH_IDS, MAX_REQUESTED_POOL_SPENDS, MAX_SEAL_POOL_RELEASES, MAX_SEAL_POOL_SPENDS,
    MAX_SEAL_SHARES_WIRE_BYTES, MAX_SYNC_PAGE_BYTES, MAX_SYNC_PAGE_ITEMS, P2pHandshakePacket,
    P2pMessage, SealPoolListRef, SealPoolSpendList, SealReserves, SyncItem, hello_chain_id_hash,
    paginate_sync_items, seal_shares_wire_bytes,
};
pub use partition_mode::{PartitionModeController, SettlementConnectivityMode};
pub use peer_locator::{MultiTransportPeerRecord, TransportLocator};
pub use rpc::{
    AssetWireRecord, CancellableSendWireRecord, DeedWireRecord, EndorsementWireRecord,
    GroupPledgeWireRecord, HtlcWireRecord, LiquidityPoolWireRecord, NodeRpcRequest,
    NodeRpcResponse, OrderWireRecord, PayChanWireRecord, PersistentRpcChannel, PollWireRecord,
    PriceFeedWireRecord, STEALTH_OUTPUTS_PER_PAGE, StealthOutputRecord, StealthOutputRecordV2,
    fetch_all_stealth_outputs, rpc_call,
};
pub use rpc::{CONTRACT_SEAL_PATIENCE, contract_op_id};
pub use rpc::{
    MAX_CANCELLABLE_SENDS_REPLY, MAX_LIMITED_KEY_QUERY, MAX_MILESTONE_PLEDGE_LIST,
    MAX_PQ_NOTE_WIRE_BYTES, MAX_PQ_NULLIFIER_QUERY, MAX_PQ_POOL_TX_BYTES, PQ_POOL_NOTES_PER_PAGE,
    PQ_POOL_PAGE_BYTES, RETIRED_REQUEST_TAGS, RETIRED_RESPONSE_TAGS,
};
pub use rpc::{MAX_OFFLINE_ALLOWANCE_QUERY, OfflineAllowanceWire, OfflineClaimWire};
pub use rpc::{
    POOL_SPEND_FINAL, POOL_SPEND_FROZEN, POOL_SPEND_REFUSED, POOL_SPEND_SETTLED,
    POOL_SPEND_UNKNOWN, POOL_SPEND_VOTING,
};
pub use rpc_family_guardian::{
    FamilyAccountWire, GuardianKeyWire, GuardianRegistrationWire, LimitedKeyAdjustWire,
    LimitedKeySpendWire, MAX_FAMILY_ACCOUNT_SPENDS,
};
pub use rpc_key_rotation::{EscapeKeyRegistrationWire, KeyRotationWire};
pub use rpc_legacy::{
    FinalizedLegacyEntryWire, LegacyCancelClaimWire, LegacyOwnerStatusWire, LegacySetPolicyWire,
    LegacyStatusQueryWire, MAX_FINALIZED_LEGACY_PAGE, MAX_FINALIZED_LEGACY_PAGE_BYTES,
    ProofOfLifeWire,
};
pub use rpc_node_update::{
    MAX_RELEASE_CHUNK_WIRE_BYTES, MAX_RELEASE_MANIFEST_WIRE_BYTES, MAX_RELEASE_MERKLE_PROOF_LEN,
    NodeUpdateStatusWire, SeedNodeReleaseChunkWire,
};
pub use rpc_vault::{
    MAX_VAULT_OR_LEGACY_SIG_BYTES, MAX_VAULT_PENDING_WIRE, VaultCancelWire, VaultDepositWire,
    VaultInfoWire, VaultQueueWire,
};
pub use sketch_reconcile::{
    EAGER_GOSSIP_FANOUT, GOSSIP_SKETCH_INTERVAL, GossipSketchTracker, build_sketch,
    compute_short_id, derive_link_sketch_keys, diff_incoming_sketch, resolve_requested_short_ids,
    siphash24,
};
pub use transport::{
    DatagramEndpoint, QUIC_UDP_MAGIC, Xq02Header, can_dial, can_dial_from, can_dial_mode,
    canonical_peer_addr, wire_peer_addr,
};
pub use wallet_peers::{
    PeerBook, PeerSource, find_nearby_nodes, network_lan_discovery_ports,
    resolve_bootstrap_specs_bounded, resolve_network_bootstrap_peers,
};

// xcr-rename: keep-begin (deprecated aliases for renamed items; docs/NAMING_MIGRATION.md)
#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(
    since = "0.5.8",
    note = "split into `kademlia_table` and `nat_detector` (docs/NAMING_MIGRATION.md)"
)]
pub mod dht {
    pub use super::kademlia_table::*;
    pub use super::nat_detector::*;
}
#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(
    since = "0.5.8",
    note = "split into `peer_locator`, `delay_tolerant_bridge`, `loopback_link`, and `partition_mode` (docs/NAMING_MIGRATION.md)"
)]
pub mod multi_transport {
    pub use super::delay_tolerant_bridge::*;
    pub use super::loopback_link::*;
    pub use super::partition_mode::*;
    pub use super::peer_locator::*;
}
#[allow(dead_code, deprecated, unused_imports)]
#[deprecated(
    since = "0.5.8",
    note = "renamed to `discovery` (docs/NAMING_MIGRATION.md)"
)]
pub mod serverless_bootstrap {
    pub use super::discovery::*;
}
#[allow(deprecated)]
pub use rpc_family::FamilyPocketWire;
#[allow(deprecated)]
pub use rpc_family::MAX_FAMILY_POCKET_SPENDS;
#[allow(deprecated)]
pub use rpc_inheritance::HeartbeatPingWire;
#[allow(deprecated)]
pub use transport::{QuicPacket, UdpQuicEndpoint};
#[allow(deprecated)]
pub use xcr_wire_protocol::{rpc_family_guardian, rpc_legacy};
// xcr-rename: keep-end
