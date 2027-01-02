// SPDX-License-Identifier: AGPL-3.0-only
//! Honest, truthful privacy and network-exposure transparency audit derived strictly
//! from live wallet state, `NodeRunMode`, `LocalNodeTelemetrySnapshot`, and local Address Book count.

use xcr_node::LocalNodeTelemetrySnapshot;

use crate::domain::state::{BalanceSyncState, NodeRunMode};

/// Whether a fact is observable by remote peers/gateways or remains strictly local.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditVisibility {
    VisibleToNetwork,
    StrictlyLocalPrivate,
}

/// Visual severity hint for rendering each transparency item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditSeverity {
    Info,
    Notice,
    Protected,
}

/// Single truthful transparency statement shown in the Security & Privacy view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditItem {
    pub title: String,
    pub value: String,
    pub detail: String,
    pub visibility: AuditVisibility,
    pub severity: AuditSeverity,
}

/// Complete live privacy & transparency audit snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransparencyAudit {
    pub visible_to_network: Vec<AuditItem>,
    pub strictly_local_private: Vec<AuditItem>,
    pub active_protections: Vec<String>,
    pub summary_line: String,
}

/// Inputs used to compute a truthful [`TransparencyAudit`].
#[derive(Clone, Debug)]
pub struct TransparencyAuditInput<'a> {
    pub node_run_mode: NodeRunMode,
    pub mining_active_now: bool,
    pub wallet_unlocked: bool,
    pub watch_only: bool,
    pub duress_active: bool,
    pub handle_badge: Option<&'a str>,
    pub address_book_count: usize,
    pub telemetry: Option<&'a LocalNodeTelemetrySnapshot>,
    pub status_feed_enabled: bool,
    pub balance_sync: &'a BalanceSyncState,
}

/// Computes a truthful, zero-spin [`TransparencyAudit`] from live application state.
pub fn build_transparency_audit(input: &TransparencyAuditInput<'_>) -> TransparencyAudit {
    let mut visible = Vec::new();
    let mut local = Vec::new();
    let mut protections = Vec::new();

    // 1. P2P Node Socket & Peer Exposure
    match input.node_run_mode {
        NodeRunMode::Off => {
            visible.push(AuditItem {
                title: "Local P2P Mesh Presence".to_owned(),
                value: "Offline (0 P2P sockets)".to_owned(),
                detail: "Local node is stopped. No UDP peer sockets are open and your IP is not advertised on the Credits P2P mesh.".to_owned(),
                visibility: AuditVisibility::VisibleToNetwork,
                severity: AuditSeverity::Protected,
            });
        }
        NodeRunMode::ValidateOnly | NodeRunMode::MineAndValidate => {
            let mode_text = if input.node_run_mode == NodeRunMode::ValidateOnly {
                "Validate-Only (mining off)"
            } else if input.mining_active_now {
                "Mining & Validating"
            } else {
                "Validating (outside mining schedule)"
            };
            let peer_count = input.telemetry.map_or(0, |t| t.peers.len());
            let listen = input
                .telemetry
                .map_or("binding…", |t| t.listen_addr.as_str());
            visible.push(AuditItem {
                title: "Local P2P Mesh Presence".to_owned(),
                value: format!("{mode_text} · {peer_count} peers"),
                detail: format!(
                    "Connected peers observe your node's UDP socket ({listen}) and protocol build during encrypted XQ02 handshakes."
                ),
                visibility: AuditVisibility::VisibleToNetwork,
                severity: AuditSeverity::Notice,
            });
        }
    }

    // 2. NAT & Observed External Endpoint
    if let Some(t) = input.telemetry {
        let ext = t
            .nat
            .observed_external_addr
            .as_deref()
            .unwrap_or("not observed");
        visible.push(AuditItem {
            title: "Observed External Endpoint".to_owned(),
            value: format!("{} ({ext})", t.nat.kind_label),
            detail: "Peers you connect to can see your external IP:port (or relay endpoint when symmetric NAT relay is active).".to_owned(),
            visibility: AuditVisibility::VisibleToNetwork,
            severity: AuditSeverity::Info,
        });

        let committee_text = if t.committee_active {
            format!("Active committee member (epoch {})", t.committee_epoch)
        } else {
            format!("Observer / non-committee (epoch {})", t.committee_epoch)
        };
        visible.push(AuditItem {
            title: "Consensus Committee Visibility".to_owned(),
            value: committee_text,
            detail: "Validator node IDs and PoNC shares are public consensus artifacts; they are cryptographically separate from your private shielded notes.".to_owned(),
            visibility: AuditVisibility::VisibleToNetwork,
            severity: AuditSeverity::Info,
        });
    }

    // 3. Public Handle & Account Identity
    if let Some(handle) = input.handle_badge {
        visible.push(AuditItem {
            title: "Public @Handle Registration".to_owned(),
            value: handle.to_owned(),
            detail: "Registered @handles map publicly to your receiving metadata on-chain; private sends still use one-time stealth outputs.".to_owned(),
            visibility: AuditVisibility::VisibleToNetwork,
            severity: AuditSeverity::Info,
        });
    } else {
        visible.push(AuditItem {
            title: "Public @Handle Registration".to_owned(),
            value: "None linked".to_owned(),
            detail: "No public @handle.xcr is advertised for the active wallet.".to_owned(),
            visibility: AuditVisibility::VisibleToNetwork,
            severity: AuditSeverity::Protected,
        });
    }

    // 4. Outbound HTTPS Status & Explorer Polling
    visible.push(AuditItem {
        title: "Public Status & Explorer Polling".to_owned(),
        value: if input.status_feed_enabled {
            "Read-only HTTPS GET (xcr-credits.net, live.xcr-credits.net)".to_owned()
        } else {
            "Disabled / offline preview".to_owned()
        },
        detail: "Fetches public JSON advisories only. Zero wallet addresses, handles, balances, or contact entries are ever included in headers or URLs.".to_owned(),
        visibility: AuditVisibility::VisibleToNetwork,
        severity: AuditSeverity::Info,
    });

    // 4b. Balance & Stealth Query Routing (Local Node vs Rotating Mainnet Peer)
    match input.balance_sync {
        BalanceSyncState::Synced {
            source_label,
            via_local_node: false,
            epoch,
        } => {
            visible.push(AuditItem {
                title: "Balance & Stealth Sync via Mainnet Peer".to_owned(),
                value: format!("{source_label} · Epoch {epoch}"),
                detail: "Because your local node is off or still catching up, balance queries are routed through a rotating Mainnet peer. Starting and syncing your Local Node makes queries 100% local.".to_owned(),
                visibility: AuditVisibility::VisibleToNetwork,
                severity: AuditSeverity::Notice,
            });
        }
        BalanceSyncState::Synced {
            source_label,
            via_local_node: true,
            epoch,
        } => {
            local.push(AuditItem {
                title: "100% Local Node Balance Queries".to_owned(),
                value: format!("{source_label} · Epoch {epoch}"),
                detail: "100% Local Node Balance Queries — your wallet address never leaves this machine.".to_owned(),
                visibility: AuditVisibility::StrictlyLocalPrivate,
                severity: AuditSeverity::Protected,
            });
        }
        BalanceSyncState::Idle | BalanceSyncState::Syncing | BalanceSyncState::Offline { .. } => {}
    }

    // 5. Strictly Local: Wallet Keystore & Custody
    let custody_value = if input.duress_active {
        "Duress Decoy Mode (primary vault hidden)".to_owned()
    } else if input.watch_only {
        "Watch-Only Descriptor (0 spending keys)".to_owned()
    } else if input.wallet_unlocked {
        "Unlocked in RAM · XCRENC06 Argon2id + XChaCha20-Poly1305".to_owned()
    } else {
        "Locked on disk · XCRENC06 Argon2id + XChaCha20-Poly1305".to_owned()
    };
    local.push(AuditItem {
        title: "Wallet Seeds & Signing Keys".to_owned(),
        value: custody_value,
        detail: "Master seeds and post-quantum signing keys are derived locally and zeroized on lock/drop. Never transmitted over any network.".to_owned(),
        visibility: AuditVisibility::StrictlyLocalPrivate,
        severity: AuditSeverity::Protected,
    });

    // 6. Strictly Local: Encrypted Address Book
    let ab_value = if input.duress_active {
        "Ephemeral decoy memory (real .contacts.xcr untouched)".to_owned()
    } else {
        format!(
            "{} local contact{} · XCRWFL02 AEAD",
            input.address_book_count,
            if input.address_book_count == 1 { "" } else { "s" }
        )
    };
    local.push(AuditItem {
        title: "Local Encrypted Address Book".to_owned(),
        value: ab_value,
        detail: "Sealed with XChaCha20-Poly1305 (XCR.APP.ADDRESS_BOOK.V1) and owner-only permissions. Zero network imports in address_book.rs; never synced to peers or servers.".to_owned(),
        visibility: AuditVisibility::StrictlyLocalPrivate,
        severity: AuditSeverity::Protected,
    });

    // 7. Strictly Local: Activity History & Memos
    local.push(AuditItem {
        title: "Activity History & Encrypted Memos".to_owned(),
        value: if input.duress_active {
            "Isolated decoy view".to_owned()
        } else {
            "Rolling AEAD segments (.history)".to_owned()
        },
        detail: "Stealth payment memos and personal notes are decrypted strictly locally using your viewing key.".to_owned(),
        visibility: AuditVisibility::StrictlyLocalPrivate,
        severity: AuditSeverity::Protected,
    });

    // 8. Network-Layer Privacy & Shielded Protections
    let stem_hops = input.telemetry.map_or(0, |t| t.dandelion_stem_hops);
    local.push(AuditItem {
        title: "Private Payment & Dandelion++ Routing".to_owned(),
        value: if stem_hops > 0 {
            format!("Active ({stem_hops} stem hop) · Shielded + ML-KEM-768 Stealth")
        } else {
            "Shielded-first + ML-KEM-768 Stealth (node offline or awaiting peers)".to_owned()
        },
        detail: "Outgoing transfers default to private shielded/stealth routing with look-alike address-poisoning verification before signing.".to_owned(),
        visibility: AuditVisibility::StrictlyLocalPrivate,
        severity: AuditSeverity::Protected,
    });

    protections.push("Zero third-party crates · 100% safe Rust (#![forbid(unsafe_code)])".to_owned());
    protections.push("Hybrid PQ signatures (ML-DSA-65 / SLH-DSA-256s) + ML-KEM-768 stealth".to_owned());
    protections.push("Local-only XCRWFL02 encrypted Address Book with look-alike poisoning guard".to_owned());
    if input.duress_active {
        protections.push("Duress decoy isolation active: real keys, history & contacts untouched".to_owned());
    }
    if input.watch_only {
        protections.push("Watch-only cold treasury mode: zero spending keys loaded".to_owned());
    }
    if stem_hops > 0 {
        protections.push("Dandelion++ transaction stem relay active".to_owned());
    }

    let summary_line = match input.node_run_mode {
        NodeRunMode::Off => format!(
            "Local node offline · {} private local contact{} · zero wallet telemetry transmitted.",
            input.address_book_count,
            if input.address_book_count == 1 { "" } else { "s" }
        ),
        NodeRunMode::ValidateOnly => format!(
            "Validate-only P2P mesh active · {} private local contact{} · keys & contacts remain strictly local.",
            input.address_book_count,
            if input.address_book_count == 1 { "" } else { "s" }
        ),
        NodeRunMode::MineAndValidate => format!(
            "Mining & validating node active · {} private local contact{} · keys & contacts remain strictly local.",
            input.address_book_count,
            if input.address_book_count == 1 { "" } else { "s" }
        ),
    };

    TransparencyAudit {
        visible_to_network: visible,
        strictly_local_private: local,
        active_protections: protections,
        summary_line,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcr_consensus::NetworkProfile;
    use xcr_node::{FlowCountersSnapshot, NatSummary, PeerTelemetryEntry};

    fn sample_telemetry() -> LocalNodeTelemetrySnapshot {
        LocalNodeTelemetrySnapshot {
            captured_at_unix_ms: 1_798_761_600_000,
            network: NetworkProfile::Mainnet,
            local_node_id_hex: "aa".repeat(32),
            listen_addr: "0.0.0.0:9400".to_owned(),
            node_running: true,
            peers: vec![PeerTelemetryEntry {
                peer_id_hex: "bb".repeat(32),
                addr: "203.0.113.10:9400".to_owned(),
                role_label: "Validator".to_owned(),
                build_label: "v2 / b212".to_owned(),
                inbound: false,
                verified: true,
                rtt_ms: Some(24),
                uptime_secs: 600,
                tx_bytes: 12_000,
                rx_bytes: 18_000,
                tx_packets: 90,
                rx_packets: 110,
                last_seen_secs_ago: 1,
            }],
            inbound_count: 0,
            outbound_count: 1,
            median_rtt_ms: Some(24),
            nat: NatSummary {
                kind_label: "Cone NAT".to_owned(),
                observed_external_addr: Some("198.51.100.42:9400".to_owned()),
                hairpin_or_relay_active: false,
                upnp_or_mapped: true,
            },
            flow: FlowCountersSnapshot::default(),
            committee_active: true,
            committee_epoch: 4820,
            relay_count: 2,
            dht_estimated_nodes: 120,
            dandelion_stem_hops: 1,
            receive_queue_depth: 0,
            receive_queue_dropped: 0,
            gossip_outbox_depth: 0,
        }
    }

    #[test]
    fn transparency_audit_accurately_reflects_node_mode_and_address_book_count() {
        let peer_sync = BalanceSyncState::Synced {
            source_label: "Mainnet Peer".to_owned(),
            via_local_node: false,
            epoch: 4820,
        };
        let offline = build_transparency_audit(&TransparencyAuditInput {
            node_run_mode: NodeRunMode::Off,
            mining_active_now: false,
            wallet_unlocked: true,
            watch_only: false,
            duress_active: false,
            handle_badge: None,
            address_book_count: 3,
            telemetry: None,
            status_feed_enabled: true,
            balance_sync: &peer_sync,
        });
        assert!(offline
            .visible_to_network
            .iter()
            .any(|i| i.title == "Local P2P Mesh Presence" && i.value.contains("Offline")));
        assert!(offline
            .visible_to_network
            .iter()
            .any(|i| i.title == "Balance & Stealth Sync via Mainnet Peer"
                && i.value.contains("Mainnet Peer")));
        assert!(offline
            .strictly_local_private
            .iter()
            .any(|i| i.title == "Local Encrypted Address Book" && i.value.contains("3 local contacts")));
        assert!(offline.summary_line.contains("3 private local contacts"));

        let tel = sample_telemetry();
        let local_sync = BalanceSyncState::Synced {
            source_label: "Local Node".to_owned(),
            via_local_node: true,
            epoch: 4820,
        };
        let online = build_transparency_audit(&TransparencyAuditInput {
            node_run_mode: NodeRunMode::MineAndValidate,
            mining_active_now: true,
            wallet_unlocked: true,
            watch_only: false,
            duress_active: false,
            handle_badge: Some("@alice.xcr"),
            address_book_count: 7,
            telemetry: Some(&tel),
            status_feed_enabled: true,
            balance_sync: &local_sync,
        });
        assert!(online
            .visible_to_network
            .iter()
            .any(|i| i.title == "Local P2P Mesh Presence"
                && i.value.contains("Mining & Validating")
                && i.value.contains("1 peers")));
        assert!(online
            .visible_to_network
            .iter()
            .any(|i| i.title == "Observed External Endpoint" && i.value.contains("198.51.100.42:9400")));
        assert!(online
            .strictly_local_private
            .iter()
            .any(|i| i.title == "100% Local Node Balance Queries"
                && i.detail.contains("never leaves this machine")));
        assert!(online
            .strictly_local_private
            .iter()
            .any(|i| i.title == "Local Encrypted Address Book" && i.value.contains("7 local contacts")));
        assert!(online
            .active_protections
            .iter()
            .any(|p| p.contains("Dandelion++")));
    }
}
