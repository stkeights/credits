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

#![forbid(unsafe_code)]
//! Peer-to-peer networking (`xcr-p2p`): the connection a node opens and keeps.
//!
//! UDP datagrams (`XQ02`), the Kademlia DHT, NAT traversal, the encrypted peer
//! handshake, Bitcoin genesis header fetching, and the wallet's request caller.
//!
//! The formats of the messages they carry are in `xcr-wire-protocol` (rules layer); they are
//! re-exported here under their old paths, so `xcr_p2p::p2p::P2pMessage` and
//! `xcr_p2p::NodeRpcRequest` still work.

pub mod alt_transport;
pub mod btc_genesis_fetch;
pub mod delay_tolerant_bridge;
pub mod discovery;
pub mod eclipse_guard;
pub mod handshake;
pub mod kademlia_driver;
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
    rpc_inheritance, rpc_key_rotation, rpc_node_update, rpc_vault, session_machine, sync_machine,
};

pub use alt_transport::{
    ALT_LINK_MAC_DOMAIN, ALT_LINK_MAC_LEN, ALT_LINK_MAGIC, AltLinkEnvelope, AltMessageClass,
    AltTransportDriver, BLE_MTU, BRIDGE_COMMIT_WIRE_LEN, DEFAULT_DTN_TTL_SECS, DTN_BUNDLE_MAGIC,
    DTN_BUNDLE_VERSION, DTN_MTU, DtnBundle, DtnBundleSpoolDriver, KISS_DATA_CMD, KISS_FEND,
    KISS_FESC, KISS_TFEND, KISS_TFESC, KissDecoder, LORA_MTU, MAX_ALT_ENVELOPE_PAYLOAD,
    MAX_DTN_BUNDLE_BYTES, MAX_DTN_DELIVERED_IDS, MAX_OVERLAY_ROUTES,
    MAX_PENDING_RADIO_REASSEMBLIES, MAX_RADIO_FRAGMENTS, OVERLAY_AUTH_KEY_DOMAIN, OVERLAY_MTU,
    OverlayBridgeDriver, PacketRadioKissDriver, RADIO_FRAG_HEADER_LEN, RADIO_FRAG_MAGIC,
    RADIO_REASSEMBLY_TIMEOUT, RadioFragment, RadioReassembler, compute_alt_link_mac,
    decode_bridge_commit, decode_radio_fragment, derive_overlay_link_key_from_shared_secret,
    derive_overlay_link_key_from_shared_secret_raw, encode_bridge_commit, encode_radio_fragment,
    fragment_for_radio, is_non_ip_locator, kiss_decode_frame, kiss_encode, non_ip_locator_tag,
    same_non_ip_kind,
};
pub use delay_tolerant_bridge::LocalityBridgeCommit;
pub use discovery::{
    DEFAULT_CIRCUIT_BYTES_PER_PEER_PER_SEC, DEFAULT_CIRCUIT_GLOBAL_BYTES_PER_SEC,
    DEFAULT_CIRCUIT_PACKETS_PER_PEER_PER_SEC, DEFAULT_COORDINATION_GLOBAL_PER_SEC,
    DEFAULT_COORDINATION_REQUESTS_PER_PEER_PER_SEC, DyadicDhtWalkReport,
    HOLE_PUNCH_NONCE_SLOT_SECS, HolePunchPlan, HolePunchRelay, KrpcDecodedResponse,
    LAN_RENDEZVOUS_MAGIC, LAN_RENDEZVOUS_MULTICAST_IPV4, LAN_RENDEZVOUS_PORT, LanRendezvousBeacon,
    LanRendezvousFrame, MAX_HOLE_PUNCH_RELAY_PEERS, MAX_HOLE_PUNCH_RELAY_PEERS_PER_SUBNET,
    MainlineDhtNode, MainlineDhtNode6, PUBLIC_MAINLINE_DHT_ROUTERS, RelayDenyReason,
    RelayForwardAction, SECONDS_PER_UTC_DAY, SIGNED_LAN_BEACON_DOMAIN, SIGNED_LAN_BEACON_MAGIC,
    SignedLanRendezvousFrame, active_rendezvous_info_hashes, active_slot_hole_punch_nonces,
    decode_and_verify_signed_lan_beacon, decode_krpc_peers_and_nodes, derive_slot_hole_punch_nonce,
    discover_via_dyadic_mainline_dht, discover_via_dyadic_mainline_dht_with_report,
    discover_via_public_mainline_dht, encode_announce_peer, encode_find_node, encode_get_peers,
    encode_get_peers_response, encode_get_peers_response_v6, is_lan_discovery_bind_eligible,
    is_lan_or_loopback_ip, query_mainline_dht_endpoints, rendezvous_info_hash,
};
pub use eclipse_guard::{
    AnchorEntry, AnchorSessionView, DEFAULT_ANCHOR_GRACE, DEFAULT_ANCHOR_MIN_AGE,
    DEFAULT_ANCHOR_ONLINE_WINDOW, DEFAULT_CANDIDATE_POOL_CAP, DEFAULT_KNOWN_TARGETS_CAP,
    DEFAULT_MAX_ANCHORS, DiverseAnchorSet, EclipseSafeCandidatePool, MAX_CANDIDATES_PER_SUBNET,
};
pub use handshake::{
    DEFAULT_V4_SUPPORTED_SUITES, HANDSHAKE_V4_TAG_INIT, HANDSHAKE_V4_TAG_INITIATOR_AUTH,
    HANDSHAKE_V4_TAG_RESP, HANDSHAKE_V4_TAG_RESPONDER_AUTH, HANDSHAKE_VERSION_V4,
    HandshakePacketV4, INBOUND_HANDSHAKE_TTL, INBOUND_HANDSHAKE_TTL_SLH_DSA, InboundHandshakes,
    InitiatorHandshakeV4, KemSuiteId, MAX_INBOUND_HANDSHAKES, MAX_INBOUND_HANDSHAKES_PER_IP,
    MAX_INBOUND_HANDSHAKES_PER_SUBNET, NegotiatedHandshakePacket, SUITE_V4_MLKEM768_HYBRID65,
    SUITE_V4_MLKEM768_SLHDSA256S, SUITE_V4_MLKEM1024_HYBRID87, SUITE_V4_MLKEM1024_SLHDSA256S,
    VersionedKemEnvelope, inbound_handshake_ttl_for_v4_suite,
};
pub use kademlia_driver::{
    KADEMLIA_ALPHA, KADEMLIA_HOP_TIMEOUT, KADEMLIA_K, KADEMLIA_QUERY_TIMEOUT, KademliaQueryDriver,
    KademliaQueryKind, KademliaQueryResult, MAX_CONCURRENT_KADEMLIA_QUERIES,
    MAX_ENDPOINT_RECORD_EPOCH_LAG, MAX_ENDPOINT_RECORD_EPOCH_LEAD,
    MAX_ENDPOINT_RECORDS_PER_RELAY_PEER, MAX_ENDPOINT_RECORDS_PER_SUBNET,
    MAX_RELAY_ONLY_ENDPOINT_RECORDS, MAX_STORED_ENDPOINT_RECORDS, OutboundKademliaRpc,
    PEER_ENDPOINT_RECORD_TTL, PeerEndpointStore,
};
pub use kademlia_table::{
    K_BUCKET_MAX_FAILURES, K_BUCKET_PRUNE_INTERVAL, K_BUCKET_REFRESH_INTERVAL, K_BUCKET_SIZE,
    K_BUCKET_STALE_AFTER, KademliaRoutingTable, PeerDescriptor, SubnetBucket, is_public_ip,
    network_range, subnet_bucket, varied_sample, xor_distance,
};
pub use loopback_link::{LoopbackEndpoint, LoopbackMessage};
pub use mainline_dht::{
    BOOTSTRAP_QUERY_SHARDS, DEFAULT_MAINLINE_DHT_ROUTERS, DEFAULT_TARGET_SHARD_ANNOUNCERS,
    DHT_DYADIC_TIERS, DHT_MIDNIGHT_LOOKAHEAD_SECS, DHT_ROUTERS_FILE, DHT_SHARD_COUNT_MAINNET,
    DHT_SHARD_COUNT_TESTNET, DHT_SHARD_EPOCH_SECS, DHT_TARGET_ANNOUNCERS_PER_SHARD,
    DYADIC_BOOTSTRAP_EARLY_STOP_PEERS, DhtBootstrapShardPlan, DhtDiscoveryConfig, DyadicDhtOutcome,
    MANDATORY_BOOTSTRAP_SHARD, MAX_DHT_FRONTIER, MAX_DHT_FRONTIER_PER_SUBNET, MAX_DHT_SHARDS,
    MAX_PERSISTED_DHT_ROUTERS, MAX_TARGET_SHARD_ANNOUNCERS, MIN_ADAPTIVE_DHT_SHARDS,
    MIN_TARGET_SHARD_ANNOUNCERS, XCR_DHT_ROUTERS_ENV, active_dht_utc_days,
    adaptive_dht_shard_count, configured_mainline_dht_routers, decode_dht_routers,
    decode_dht_routers_allow_loopback, dht_shard_count, dyadic_cold_bootstrap_query_plan,
    dyadic_dht_infohash, dyadic_shard_for_node, dyadic_tier_shard_count, encode_dht_routers,
    encode_get_peers_bep32, encode_get_peers_response_dual, find_and_announce_dyadic_dht_peers,
    find_and_announce_dyadic_dht_peers_at, find_and_announce_mainline_dht_peers,
    find_and_announce_mainline_dht_peers_with_config, load_dht_routers, network_dht_infohash,
    network_dht_shard_infohash, network_dht_shard_infohash_for_count, parse_dht_router_list,
    save_dht_routers, select_adaptive_bootstrap_shard_plan, select_bootstrap_shard_plan,
    select_dyadic_announce_targets, should_announce_dyadic_tier, should_announce_to_dht,
    try_encode_dht_routers,
};
pub use nat_detector::{
    MAX_NAT_OBSERVATIONS, NAT_OBSERVATION_WINDOW, NAT_QUORUM_MIN_PEERS, NatDetector, NatTopology,
};
pub use p2p::{
    GOSSIP_SKETCH_KIND_CONTRACT_OPS, GOSSIP_SKETCH_KIND_SHARES, MAX_EPOCH_SEAL_SHARES,
    MAX_GOSSIP_SKETCH_IDS, MAX_HOLE_PUNCH_RELAY_PAYLOAD_BYTES, MAX_REQUESTED_POOL_SPENDS,
    MAX_SEAL_POOL_RELEASES, MAX_SEAL_POOL_SPENDS, MAX_SEAL_SHARES_WIRE_BYTES, MAX_SYNC_PAGE_BYTES,
    MAX_SYNC_PAGE_ITEMS, P2pHandshakePacket, P2pMessage, PeerEndpointRecord, SealPoolListRef,
    SealPoolSpendList, SealReserves, SwarmBitfieldWire, SyncItem, hello_chain_id_hash,
    paginate_sync_items, seal_shares_wire_bytes,
};
pub use partition_mode::{PartitionModeController, SettlementConnectivityMode};
pub use peer_locator::{MultiTransportPeerRecord, TransportLocator};
pub use rpc::CONTRACT_SEAL_PATIENCE;
pub use rpc::contract_op_id;
pub use rpc::{
    AssetWireRecord, CancellableSendWireRecord, ContractWaitPolicy, DEFAULT_DEAD_PEER_BASE_BACKOFF,
    DEFAULT_DEAD_PEER_MAX_BACKOFF, DeedWireRecord, EndorsementWireRecord, FnRpcObserver,
    GroupPledgeWireRecord, HtlcWireRecord, LiquidityPoolWireRecord, MAX_COMPACT_HEADERS_PER_REPLY,
    MAX_CONTRACT_RETRY_MS, MAX_STEALTH_OUTPUTS_SINCE_PER_PAGE, MIN_CONTRACT_RETRY_MS,
    NodeRpcRequest, NodeRpcResponse, NoopRpcObserver, OrderWireRecord, PayChanWireRecord,
    PersistentRpcChannel, PollWireRecord, PqPoolCompactHeadersResult, PriceFeedWireRecord,
    RpcEvent, RpcObserver, RpcTransport, STEALTH_OUTPUTS_PER_PAGE, StealthOutputRecord,
    StealthOutputRecordV2, StealthOutputRecordV3, StealthOutputWire, StealthOutputsSinceResult,
    encode_send_and_zeroize, fetch_all_stealth_outputs, fetch_all_stealth_outputs_v3,
    fetch_pq_pool_compact_headers, fetch_stealth_outputs_since, request_accepts_contract_pending,
    rpc_call, rpc_call_bounded_patience, zeroize_request_secrets,
};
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
pub use rpc_family::{
    FamilyAccountWire, LimitedKeyAdjustWire, LimitedKeySpendWire, MAX_FAMILY_ACCOUNT_SPENDS,
};
pub use rpc_guardian::{GuardianKeyWire, GuardianRegistrationWire};
pub use rpc_inheritance::{
    FinalizedLegacyEntryWire, LegacyCancelClaimWire, LegacyOwnerStatusWire, LegacySetPolicyWire,
    LegacyStatusQueryWire, MAX_FINALIZED_LEGACY_PAGE, MAX_FINALIZED_LEGACY_PAGE_BYTES,
    ProofOfLifeWire,
};
pub use rpc_key_rotation::{EscapeKeyRegistrationWire, KeyRotationWire};
pub use rpc_node_update::{
    MAX_RELEASE_CHUNK_WIRE_BYTES, MAX_RELEASE_MANIFEST_WIRE_BYTES, MAX_RELEASE_MERKLE_PROOF_LEN,
    NodeUpdateStatusWire, SeedNodeReleaseChunkWire,
};
pub use rpc_vault::{
    MAX_VAULT_OR_LEGACY_SIG_BYTES, MAX_VAULT_PENDING_WIRE, VaultCancelWire, VaultDepositWire,
    VaultInfoWire, VaultQueueWire,
};
pub use sketch_reconcile::{
    EAGER_GOSSIP_FANOUT, GOSSIP_SKETCH_INTERVAL, GossipSketchTracker,
    MAX_LAZY_SKETCH_PEERS_PER_TICK, build_sketch, compute_short_id, derive_link_sketch_keys,
    diff_incoming_sketch, resolve_requested_short_ids, siphash24,
};
pub use transport::{
    COMMITTEE_RECEIVE_QUEUE_DATAGRAMS, DatagramEndpoint, ESTABLISHED_RECEIVE_QUEUE_DATAGRAMS,
    MAX_COMMITTEE_QUEUED_PER_PEER, MAX_COMMITTEE_REASSEMBLIES, MAX_COMMITTEE_REASSEMBLY_BYTES,
    MAX_INBOUND_COOKIES_PER_IP, MAX_INBOUND_COOKIES_PER_SUBNET, MAX_KNOWN_PEER_REASSEMBLIES,
    MAX_KNOWN_REASSEMBLY_BYTES, MAX_PHASE1_PACKETS_PER_TICK, MAX_PHASE1_PER_PEER_PER_TICK,
    MAX_PREAUTH_COOKIES, MAX_UNKNOWN_PEER_REASSEMBLIES, MAX_UNKNOWN_REASSEMBLIES_PER_IP,
    MAX_UNKNOWN_REASSEMBLIES_PER_SUBNET, MAX_UNKNOWN_REASSEMBLY_BYTES,
    PREAUTH_RPC_RESPONSE_AMPLIFICATION, ParsedFragment, QUIC_UDP_MAGIC, ReassemblyTier,
    ReceivePriority, ReceiveQueueStats, SESSION_REKEY_GRACE_MS, Session, SessionOpenError,
    SessionRekeyError, UNAUTH_RECEIVE_QUEUE_DATAGRAMS, Xq02Header, can_dial, can_dial_from,
    can_dial_mode, canonical_peer_addr, encode_xqf2_fragment, encode_xqf3_fragment, parse_fragment,
    wire_peer_addr,
};
pub use wallet_peers::{
    MAX_NEARBY_NODES, PeerBook, PeerSource, find_nearby_nodes, find_nearby_nodes_for_network,
    network_lan_discovery_ports, network_lan_discovery_ports_with_local,
    resolve_bootstrap_specs_bounded, resolve_network_bootstrap_peers,
};
