// SPDX-License-Identifier: AGPL-3.0-only
//! Complete immutable UI snapshot and command types shared between the background
//! controller (`crate::backend`) and the native `xcr-mia-ui` renderer (`crate::ui`).

use std::path::PathBuf;

use xcr_consensus::NetworkProfile;
use xcr_node::{
    FlowCountersSnapshot, LocalNodeTelemetrySnapshot, MiningSchedule, NatSummary,
    PeerTelemetryEntry,
};
use xcr_primitives::BITS_PER_CREDIT;
use xcr_secrets::ZeroizingPassphrase;

use crate::domain::address_book::{
    AddressBookEntry, ContactAddress, LookalikeWarning, check_words_for_address,
};
use crate::domain::status_feed::{
    DailyUptimePoint, ExplorerNetworkSummary, IncidentPostmortem, IncidentUpdate, LoadState,
    NetworkStatusFeed, OngoingWorkItem, OverallStatus, ProtocolChangeItem, RemediationItem,
    StatusBanner, StatusComponent, StatusIncident, StatusLink,
};
use crate::domain::transparency::{
    TransparencyAudit, TransparencyAuditInput, build_transparency_audit,
};
use crate::domain::wallet_catalog::{
    DiscoveredWallet, LOCATION_CREDITS_LOCAL, LOCATION_DESKTOP_ROAMING, LOCATION_NODE_MINER,
    WalletKind,
};

/// Maximum number of 1-second rolling telemetry samples kept for sparklines.
pub const SPARKLINE_HISTORY_CAP: usize = 48;

/// Top-level navigation sections of Credits Desktop.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum AppSection {
    #[default]
    Wallet,
    AddressBook,
    LocalMesh,
    MinerNode,
    NetworkStatus,
    SecurityPrivacy,
}

impl AppSection {
    pub const ALL: [Self; 6] = [
        Self::Wallet,
        Self::AddressBook,
        Self::LocalMesh,
        Self::MinerNode,
        Self::NetworkStatus,
        Self::SecurityPrivacy,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Wallet => "Wallet",
            Self::AddressBook => "Address Book",
            Self::LocalMesh => "Local Mesh",
            Self::MinerNode => "Miner & Node",
            Self::NetworkStatus => "Network Status",
            Self::SecurityPrivacy => "Security & Privacy",
        }
    }
}

/// Visual theme mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ThemeMode {
    #[default]
    Dark,
    Light,
}

/// Sub-tabs inside the Wallet section.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum WalletTab {
    #[default]
    Overview,
    Send,
    Receive,
    Activity,
    Wallets,
}

/// Sub-tabs inside the Live Network Status section.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum StatusSubTab {
    #[default]
    Overview,
    Components,
    Incidents,
    ProtocolUpgrades,
    Remediations,
}

/// Explicit 3-state local node / miner operating mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum NodeRunMode {
    #[default]
    Off,
    ValidateOnly,
    MineAndValidate,
}

impl NodeRunMode {
    /// Returns `true` when the local mesh node should remain running.
    pub const fn keeps_node_running(self) -> bool {
        matches!(self, Self::ValidateOnly | Self::MineAndValidate)
    }

    pub const fn code(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::ValidateOnly => "validate",
            Self::MineAndValidate => "mine",
        }
    }

    pub fn from_code(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "validate" | "validate_only" | "validate-only" => Self::ValidateOnly,
            "mine" | "mine_and_validate" | "mine-and-validate" => Self::MineAndValidate,
            _ => Self::Off,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Off => "Stopped",
            Self::ValidateOnly => "Validate Only",
            Self::MineAndValidate => "Mine & Validate",
        }
    }
}

/// CPU thread allocation preset for local PoNC mining.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CpuPreset {
    Eco,
    #[default]
    Balanced,
    Max,
}

impl CpuPreset {
    pub fn thread_count(self) -> usize {
        let cores = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(4);
        match self {
            Self::Eco => (cores / 4).max(1),
            Self::Balanced => (cores / 2).max(1),
            Self::Max => cores.saturating_sub(1).max(1),
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Eco => "Eco (25%)",
            Self::Balanced => "Balanced (50%)",
            Self::Max => "Max (All - 1)",
        }
    }

    pub const fn code(self) -> &'static str {
        match self {
            Self::Eco => "eco",
            Self::Balanced => "balanced",
            Self::Max => "max",
        }
    }

    pub fn from_code(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "eco" | "low" => Self::Eco,
            "max" | "high" | "turbo" => Self::Max,
            _ => Self::Balanced,
        }
    }
}

/// Daily local-time mining schedule state mirrored into the UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MiningScheduleUi {
    pub enabled: bool,
    pub start_minute: u16,
    pub end_minute: u16,
}

impl Default for MiningScheduleUi {
    fn default() -> Self {
        Self {
            enabled: false,
            start_minute: MiningSchedule::OVERNIGHT.start_minute,
            end_minute: MiningSchedule::OVERNIGHT.end_minute,
        }
    }
}

impl MiningScheduleUi {
    pub fn to_schedule(self) -> Option<MiningSchedule> {
        if !self.enabled {
            return None;
        }
        MiningSchedule::new(self.start_minute, self.end_minute).ok()
    }

    pub fn format_window(self) -> String {
        format!(
            "{}-{}",
            MiningSchedule::format_hhmm(self.start_minute),
            MiningSchedule::format_hhmm(self.end_minute)
        )
    }
}

/// One wallet activity row displayed in the Wallet Overview / Activity tab.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityRow {
    pub timestamp: String,
    pub direction: String,
    pub amount_display: String,
    pub counterparty: String,
    pub memo: String,
    pub privacy_badge: String,
    pub reference: String,
}

/// Wallet custody & security posture summary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecuritySummary {
    pub wallet_kind: Option<WalletKind>,
    pub scheme_badge: String,
    pub duress_configured: bool,
    pub duress_active: bool,
    pub watch_only: bool,
    pub backup_verified: bool,
    pub daily_limit_label: String,
    pub guardian_summary: String,
    pub owner_only_verified: bool,
}

/// Single pre-flight readiness check row from `xcr_console_node::check_readiness`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadinessCheckRow {
    pub label: String,
    pub ok: bool,
    pub detail: String,
}

/// Single sanitized local node log entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogRow {
    pub line: String,
    pub level: String,
}

/// Live local RPC fee market summary (`GetFeeMarket`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeeMarketSummary {
    pub epoch: u64,
    pub elastic_active: bool,
    pub base_fee_xcr: String,
    pub fast_pay_min_xcr: String,
    pub contract_min_xcr: String,
    pub pool_min_xcr: String,
}

/// Live local RPC chain & network summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalNodeRpcSummary {
    pub epoch: u64,
    pub connected_peers: u64,
    pub active_miners: u64,
    pub finalized_tx_count: u64,
    pub supply_xcr: String,
    pub burned_xcr: String,
    pub work_credit_rate: Option<String>,
    pub state_commitment_epoch: Option<u64>,
    pub transport_locator_count: usize,
    pub via_label: String,
}

/// Live signed Tier 2 P2P node auto-update summary (`GetNodeUpdateStatus`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeUpdateSummary {
    pub current_build: u64,
    pub current_version: String,
    pub latest_seen_build: u64,
    pub staged_ready_build: u64,
    pub auto_update_mode: String,
    pub canary_wave: String,
    pub peers_ahead_count: u64,
    pub total_peers: u64,
}

/// Severity level for transient in-app banner / toast notifications.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BannerLevel {
    Info,
    Success,
    Warning,
    Error,
}

/// Live balance & stealth synchronization state for the active wallet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum BalanceSyncState {
    #[default]
    Idle,
    Syncing,
    Synced {
        source_label: String,
        via_local_node: bool,
        epoch: u64,
    },
    Offline {
        reason: String,
    },
}

/// Live UI-facing state of the Credits Desktop signed self-updater.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum AppUpdateUiStatus {
    #[default]
    UpToDate,
    Checking,
    Available {
        version: String,
        build: u64,
        required_notice: Option<String>,
    },
    Downloading {
        version: String,
    },
    StagedReady {
        version: String,
        build: u64,
        required_notice: Option<String>,
    },
    Installing {
        version: String,
    },
    Error(String),
}

/// Transient in-app status banner shown at the top of the workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BannerNotice {
    pub level: BannerLevel,
    pub title: String,
    pub detail: String,
}

/// Complete read-only snapshot rendered by `xcr-mia-ui` on every frame without blocking.
#[derive(Clone, Debug)]
pub struct DesktopSnapshot {
    pub section: AppSection,
    pub theme: ThemeMode,
    pub wallet_tab: WalletTab,
    pub status_sub_tab: StatusSubTab,

    pub network: NetworkProfile,
    pub network_name: String,
    pub data_dir_display: String,

    pub wallets: Vec<DiscoveredWallet>,
    pub active_wallet_id: Option<String>,
    pub active_wallet_path: Option<PathBuf>,
    pub active_wallet_label: String,
    pub wallet_unlocked: bool,
    pub wallet_watch_only: bool,
    pub duress_active: bool,

    pub total_balance_bits: u128,
    pub public_balance_bits: u128,
    pub shielded_balance_bits: u128,
    pub pending_stealth_bits: u128,
    pub vault_balance_bits: u128,
    pub balance_sync: BalanceSyncState,
    pub receive_address: Option<String>,
    pub shielded_address: Option<String>,
    pub stealth_short_code: Option<String>,
    pub handle_badge: Option<String>,
    pub recent_recovery_words: Option<Vec<String>>,

    pub activity: Vec<ActivityRow>,
    pub activity_count: u64,

    pub contacts: Vec<AddressBookEntry>,
    pub selected_contact_id: Option<String>,
    pub lookalike_warning: Option<LookalikeWarning>,

    pub node_run_mode: NodeRunMode,
    pub node_running: bool,
    pub node_pid: Option<u32>,
    pub node_rpc_addr: Option<String>,
    pub mining_active_now: bool,
    pub cpu_preset: CpuPreset,
    pub miner_threads: usize,
    pub hashrate_hps: u64,
    pub epoch_weight: u64,
    pub mining_schedule: MiningScheduleUi,
    pub reward_routing: String,

    pub local_telemetry: Option<LocalNodeTelemetrySnapshot>,
    pub tx_bps_history: Vec<u64>,
    pub rx_bps_history: Vec<u64>,
    pub peer_count_history: Vec<u64>,

    pub rpc_summary: Option<LocalNodeRpcSummary>,
    pub fee_market: Option<FeeMarketSummary>,
    pub update_status: Option<NodeUpdateSummary>,
    pub app_update_status: AppUpdateUiStatus,
    pub auto_stage_updates: bool,
    pub update_prompt_dismissed_today: bool,
    pub readiness_checks: Vec<ReadinessCheckRow>,
    pub all_ready: bool,
    pub logs: Vec<LogRow>,

    pub status_feed: LoadState<NetworkStatusFeed>,
    pub explorer_summary: LoadState<ExplorerNetworkSummary>,

    pub security: SecuritySummary,
    pub transparency: TransparencyAudit,

    pub banner: Option<BannerNotice>,
    pub last_updated_unix_secs: u64,
    pub preview_mode: bool,
}

impl Default for DesktopSnapshot {
    fn default() -> Self {
        let mut snap = Self {
            section: AppSection::Wallet,
            theme: ThemeMode::Dark,
            wallet_tab: WalletTab::Overview,
            status_sub_tab: StatusSubTab::Overview,
            network: NetworkProfile::Mainnet,
            network_name: "mainnet".to_owned(),
            data_dir_display: String::new(),
            wallets: Vec::new(),
            active_wallet_id: None,
            active_wallet_path: None,
            active_wallet_label: "No Wallet Selected".to_owned(),
            wallet_unlocked: false,
            wallet_watch_only: false,
            duress_active: false,
            total_balance_bits: 0,
            public_balance_bits: 0,
            shielded_balance_bits: 0,
            pending_stealth_bits: 0,
            vault_balance_bits: 0,
            balance_sync: BalanceSyncState::Idle,
            receive_address: None,
            shielded_address: None,
            stealth_short_code: None,
            handle_badge: None,
            recent_recovery_words: None,
            activity: Vec::new(),
            activity_count: 0,
            contacts: Vec::new(),
            selected_contact_id: None,
            lookalike_warning: None,
            node_run_mode: NodeRunMode::Off,
            node_running: false,
            node_pid: None,
            node_rpc_addr: None,
            mining_active_now: false,
            cpu_preset: CpuPreset::Balanced,
            miner_threads: CpuPreset::Balanced.thread_count(),
            hashrate_hps: 0,
            epoch_weight: 0,
            mining_schedule: MiningScheduleUi::default(),
            reward_routing: "Rewards go to the node's own wallet.".to_owned(),
            local_telemetry: None,
            tx_bps_history: Vec::new(),
            rx_bps_history: Vec::new(),
            peer_count_history: Vec::new(),
            rpc_summary: None,
            fee_market: None,
            update_status: None,
            app_update_status: AppUpdateUiStatus::UpToDate,
            auto_stage_updates: true,
            update_prompt_dismissed_today: false,
            readiness_checks: Vec::new(),
            all_ready: false,
            logs: Vec::new(),
            status_feed: LoadState::Loading,
            explorer_summary: LoadState::Loading,
            security: SecuritySummary {
                scheme_badge: "Hybrid65 (Schnorr25519+ML-DSA-65)".to_owned(),
                daily_limit_label: "Unlimited".to_owned(),
                guardian_summary: "Not configured".to_owned(),
                ..SecuritySummary::default()
            },
            transparency: TransparencyAudit::default(),
            banner: None,
            last_updated_unix_secs: 0,
            preview_mode: false,
        };
        snap.recompute_transparency();
        snap
    }
}

impl DesktopSnapshot {
    /// Recomputes [`Self::transparency`] truthfully from current snapshot fields.
    pub fn recompute_transparency(&mut self) {
        self.transparency = build_transparency_audit(&TransparencyAuditInput {
            node_run_mode: self.node_run_mode,
            mining_active_now: self.mining_active_now,
            wallet_unlocked: self.wallet_unlocked,
            watch_only: self.wallet_watch_only,
            duress_active: self.duress_active,
            handle_badge: self.handle_badge.as_deref(),
            address_book_count: self.contacts.len(),
            telemetry: self.local_telemetry.as_ref(),
            status_feed_enabled: !self.preview_mode,
            balance_sync: &self.balance_sync,
        });
    }

    /// Deterministic, rich, non-secret sample snapshot covering all 6 views for headless UI
    /// golden-frame rendering and interactive preview tests.
    pub fn preview_sample() -> Self {
        let mut snap = Self {
            preview_mode: true,
            network: NetworkProfile::Mainnet,
            network_name: "mainnet".to_owned(),
            data_dir_display: "~/.credits".to_owned(),
            ..Self::default()
        };

        let primary_path = PathBuf::from("/preview/wallet.xcr");
        let savings_path = PathBuf::from("/preview/wallets/savings.wallet");
        let cold_path = PathBuf::from("/preview/wallets/cold-treasury.wallet.watch");

        snap.wallets = vec![
            DiscoveredWallet {
                id: "default".to_owned(),
                label: "Primary Wallet".to_owned(),
                location_label: LOCATION_CREDITS_LOCAL.to_owned(),
                path: primary_path.clone(),
                kind: WalletKind::Encrypted,
                address_preview: Some("address:9f2c41…a0b7e4".to_owned()),
                handle_preview: Some("@sovereign.xcr".to_owned()),
                file_size_bytes: 1_536,
                modified_unix_secs: 1_798_761_600,
                is_active: true,
                has_address_book: true,
                network: NetworkProfile::Mainnet,
            },
            DiscoveredWallet {
                id: "savings".to_owned(),
                label: "Savings".to_owned(),
                location_label: LOCATION_DESKTOP_ROAMING.to_owned(),
                path: savings_path,
                kind: WalletKind::Encrypted,
                address_preview: Some("address:4c8e12…f93d10".to_owned()),
                handle_preview: None,
                file_size_bytes: 1_536,
                modified_unix_secs: 1_798_760_000,
                is_active: false,
                has_address_book: true,
                network: NetworkProfile::Mainnet,
            },
            DiscoveredWallet {
                id: "cold-treasury-watch".to_owned(),
                label: "Cold Treasury".to_owned(),
                location_label: LOCATION_NODE_MINER.to_owned(),
                path: cold_path,
                kind: WalletKind::WatchOnly,
                address_preview: Some("address:7a1b90…e22c88".to_owned()),
                handle_preview: Some("@treasury.xcr".to_owned()),
                file_size_bytes: 412,
                modified_unix_secs: 1_798_750_000,
                is_active: false,
                has_address_book: false,
                network: NetworkProfile::Mainnet,
            },
        ];

        snap.active_wallet_id = Some("default".to_owned());
        snap.active_wallet_path = Some(primary_path);
        snap.active_wallet_label = "Primary Wallet".to_owned();
        snap.wallet_unlocked = true;
        snap.wallet_watch_only = false;
        snap.duress_active = false;

        snap.public_balance_bits = 1_240 * BITS_PER_CREDIT + 250_000_000_000;
        snap.shielded_balance_bits = 41_579 * BITS_PER_CREDIT + 250_000_000_000;
        snap.pending_stealth_bits = 12 * BITS_PER_CREDIT;
        snap.vault_balance_bits = 5_000 * BITS_PER_CREDIT;
        snap.total_balance_bits = snap
            .public_balance_bits
            .saturating_add(snap.shielded_balance_bits)
            .saturating_add(snap.pending_stealth_bits)
            .saturating_add(snap.vault_balance_bits);
        snap.balance_sync = BalanceSyncState::Synced {
            source_label: "Local Node".to_owned(),
            via_local_node: true,
            epoch: 4820,
        };
        snap.app_update_status = AppUpdateUiStatus::UpToDate;
        snap.auto_stage_updates = true;
        snap.update_prompt_dismissed_today = false;

        snap.receive_address =
            Some("address:9f2c41aa0b7e4491d8c3027e5511aa90bb88cc77dd66ee55ff44001122a0b7e4".to_owned());
        snap.shielded_address =
            Some("address/shielded:xcrpq1q8f7a9c2e4b6d8f0a1c3e5b7d9f1a3c5e7b9d2f4a6c8e0".to_owned());
        snap.stealth_short_code = Some("xcrsid1_7k4m9p2x8r5n3v6w".to_owned());
        snap.handle_badge = Some("@sovereign.xcr".to_owned());

        snap.activity = vec![
            ActivityRow {
                timestamp: "2027-01-02 14:48 UTC".to_owned(),
                direction: "Received".to_owned(),
                amount_display: "+125.0000 XCR".to_owned(),
                counterparty: "Alice Mercer (@alice.xcr)".to_owned(),
                memo: "Epoch 4819 settlement".to_owned(),
                privacy_badge: "Shielded PQ".to_owned(),
                reference: "tx_8841a9c0".to_owned(),
            },
            ActivityRow {
                timestamp: "2027-01-02 12:15 UTC".to_owned(),
                direction: "Sent".to_owned(),
                amount_display: "-18.5000 XCR".to_owned(),
                counterparty: "Hardware Lab (@hwlab.xcr)".to_owned(),
                memo: "Metal backup plate order".to_owned(),
                privacy_badge: "Stealth ML-KEM".to_owned(),
                reference: "tx_7721f0b2".to_owned(),
            },
            ActivityRow {
                timestamp: "2027-01-02 09:02 UTC".to_owned(),
                direction: "Reward".to_owned(),
                amount_display: "+4.2500 XCR".to_owned(),
                counterparty: "PoNC Epoch 4810".to_owned(),
                memo: "Local node validation & compute share".to_owned(),
                privacy_badge: "Protocol Mint".to_owned(),
                reference: "ep_4810".to_owned(),
            },
        ];
        snap.activity_count = 3;

        let alice_addr =
            "address/shielded:xcrpq1alice9f2c41aa0b7e4491d8c3027e5511aa90bb88cc77dd66".to_owned();
        let hwlab_addr =
            "address:4c8e12aa90bb88cc77dd66ee55ff440011223344556677889900aabbccddeeff".to_owned();
        let treasury_addr =
            "address:7a1b90ccddeeff00112233445566778899aabbccddeeff001122334455e22c88".to_owned();

        snap.contacts = vec![
            AddressBookEntry {
                id: "ct_alice".to_owned(),
                display_name: "Alice Mercer".to_owned(),
                notes: "Verified check-words over voice call".to_owned(),
                tags: vec!["trusted".to_owned(), "peer".to_owned()],
                addresses: vec![ContactAddress {
                    label: "Shielded".to_owned(),
                    check_words: check_words_for_address(&alice_addr),
                    address: alice_addr,
                    handle: Some("@alice.xcr".to_owned()),
                    tofu_pinned: true,
                    verified: true,
                    last_used_unix_secs: Some(1_798_761_500),
                }],
                created_unix_secs: 1_798_700_000,
                updated_unix_secs: 1_798_761_500,
            },
            AddressBookEntry {
                id: "ct_hwlab".to_owned(),
                display_name: "Hardware Lab".to_owned(),
                notes: "Century titanium plates & Faraday pouches".to_owned(),
                tags: vec!["vendor".to_owned()],
                addresses: vec![ContactAddress {
                    label: "Billing".to_owned(),
                    check_words: check_words_for_address(&hwlab_addr),
                    address: hwlab_addr,
                    handle: Some("@hwlab.xcr".to_owned()),
                    tofu_pinned: true,
                    verified: false,
                    last_used_unix_secs: Some(1_798_750_000),
                }],
                created_unix_secs: 1_798_710_000,
                updated_unix_secs: 1_798_750_000,
            },
            AddressBookEntry {
                id: "ct_treasury".to_owned(),
                display_name: "Cold Treasury Vault".to_owned(),
                notes: "Air-gapped SLH-DSA-256s cold signing machine".to_owned(),
                tags: vec!["cold".to_owned(), "self".to_owned()],
                addresses: vec![ContactAddress {
                    label: "Cold Vault".to_owned(),
                    check_words: check_words_for_address(&treasury_addr),
                    address: treasury_addr,
                    handle: Some("@treasury.xcr".to_owned()),
                    tofu_pinned: true,
                    verified: true,
                    last_used_unix_secs: Some(1_798_740_000),
                }],
                created_unix_secs: 1_798_690_000,
                updated_unix_secs: 1_798_740_000,
            },
        ];
        snap.selected_contact_id = Some("ct_alice".to_owned());

        snap.node_run_mode = NodeRunMode::MineAndValidate;
        snap.node_running = true;
        snap.node_pid = Some(14_820);
        snap.node_rpc_addr = Some("127.0.0.1:9401".to_owned());
        snap.mining_active_now = true;
        snap.cpu_preset = CpuPreset::Balanced;
        snap.miner_threads = 4;
        snap.hashrate_hps = 184_500;
        snap.epoch_weight = 14_200;
        snap.mining_schedule = MiningScheduleUi {
            enabled: false,
            start_minute: MiningSchedule::OVERNIGHT.start_minute,
            end_minute: MiningSchedule::OVERNIGHT.end_minute,
        };
        snap.reward_routing = "Rewards go to @sovereign.xcr (signed pay_to.policy)".to_owned();

        let peers = vec![
            PeerTelemetryEntry {
                peer_id_hex: "11".repeat(32),
                addr: "198.51.100.11:9400".to_owned(),
                role_label: "Validator".to_owned(),
                build_label: "v2 / b212".to_owned(),
                inbound: false,
                verified: true,
                rtt_ms: Some(18),
                uptime_secs: 14_200,
                tx_bytes: 1_840_220,
                rx_bytes: 2_390_110,
                tx_packets: 12_400,
                rx_packets: 14_920,
                last_seen_secs_ago: 0,
            },
            PeerTelemetryEntry {
                peer_id_hex: "22".repeat(32),
                addr: "198.51.100.22:9400".to_owned(),
                role_label: "Validator".to_owned(),
                build_label: "v2 / b212".to_owned(),
                inbound: true,
                verified: true,
                rtt_ms: Some(26),
                uptime_secs: 11_800,
                tx_bytes: 1_410_000,
                rx_bytes: 1_920_400,
                tx_packets: 9_800,
                rx_packets: 11_210,
                last_seen_secs_ago: 1,
            },
            PeerTelemetryEntry {
                peer_id_hex: "33".repeat(32),
                addr: "203.0.113.33:9400".to_owned(),
                role_label: "Relay".to_owned(),
                build_label: "v2 / b212".to_owned(),
                inbound: false,
                verified: true,
                rtt_ms: Some(34),
                uptime_secs: 9_420,
                tx_bytes: 890_120,
                rx_bytes: 1_120_880,
                tx_packets: 6_110,
                rx_packets: 7_450,
                last_seen_secs_ago: 0,
            },
            PeerTelemetryEntry {
                peer_id_hex: "44".repeat(32),
                addr: "203.0.113.44:9400".to_owned(),
                role_label: "Bootstrap".to_owned(),
                build_label: "v2 / b212".to_owned(),
                inbound: false,
                verified: true,
                rtt_ms: Some(41),
                uptime_secs: 14_500,
                tx_bytes: 620_000,
                rx_bytes: 790_500,
                tx_packets: 4_300,
                rx_packets: 5_100,
                last_seen_secs_ago: 2,
            },
            PeerTelemetryEntry {
                peer_id_hex: "55".repeat(32),
                addr: "198.51.100.55:9400".to_owned(),
                role_label: "Peer".to_owned(),
                build_label: "v2 / b212".to_owned(),
                inbound: true,
                verified: true,
                rtt_ms: Some(52),
                uptime_secs: 4_810,
                tx_bytes: 340_900,
                rx_bytes: 410_200,
                tx_packets: 2_210,
                rx_packets: 2_690,
                last_seen_secs_ago: 1,
            },
            PeerTelemetryEntry {
                peer_id_hex: "66".repeat(32),
                addr: "203.0.113.66:9400".to_owned(),
                role_label: "Validator".to_owned(),
                build_label: "v2 / b212".to_owned(),
                inbound: false,
                verified: true,
                rtt_ms: Some(29),
                uptime_secs: 8_900,
                tx_bytes: 1_120_000,
                rx_bytes: 1_450_000,
                tx_packets: 7_900,
                rx_packets: 9_120,
                last_seen_secs_ago: 0,
            },
        ];

        snap.local_telemetry = Some(LocalNodeTelemetrySnapshot {
            captured_at_unix_ms: 1_798_761_600_000,
            network: NetworkProfile::Mainnet,
            local_node_id_hex: "9f2c41aa0b7e4491d8c3027e5511aa90bb88cc77dd66ee55ff44001122a0b7e4"
                .to_owned(),
            listen_addr: "0.0.0.0:9400".to_owned(),
            node_running: true,
            peers,
            inbound_count: 2,
            outbound_count: 4,
            median_rtt_ms: Some(31),
            nat: NatSummary {
                kind_label: "Cone NAT".to_owned(),
                observed_external_addr: Some("198.51.100.201:9400".to_owned()),
                hairpin_or_relay_active: false,
                upnp_or_mapped: true,
            },
            flow: FlowCountersSnapshot {
                tx_bytes_total: 6_221_240,
                rx_bytes_total: 8_082_090,
                tx_packets_total: 42_720,
                rx_packets_total: 50_490,
                gossip_tx_packets: 18_400,
                gossip_rx_packets: 21_900,
                consensus_tx_packets: 15_120,
                consensus_rx_packets: 17_240,
                sync_tx_packets: 9_200,
                sync_rx_packets: 11_350,
                tx_bytes_per_sec: 48_640,
                rx_bytes_per_sec: 72_192,
            },
            committee_active: true,
            committee_epoch: 4820,
            relay_count: 3,
            dht_estimated_nodes: 312,
            dandelion_stem_hops: 1,
            receive_queue_depth: 4,
            receive_queue_dropped: 0,
            gossip_outbox_depth: 2,
        });

        snap.tx_bps_history = (0..SPARKLINE_HISTORY_CAP)
            .map(|i| 32_000 + ((i as u64 * 17) % 28_000))
            .collect();
        snap.rx_bps_history = (0..SPARKLINE_HISTORY_CAP)
            .map(|i| 54_000 + ((i as u64 * 23) % 36_000))
            .collect();
        snap.peer_count_history = vec![6; SPARKLINE_HISTORY_CAP];

        snap.rpc_summary = Some(LocalNodeRpcSummary {
            epoch: 4820,
            connected_peers: 6,
            active_miners: 27,
            finalized_tx_count: 19_244,
            supply_xcr: "12,450,890.5000 XCR".to_owned(),
            burned_xcr: "4,812.2500 XCR".to_owned(),
            work_credit_rate: Some("1,420.50 work/XCR".to_owned()),
            state_commitment_epoch: Some(4820),
            transport_locator_count: 6,
            via_label: "Local Node".to_owned(),
        });
        snap.fee_market = Some(FeeMarketSummary {
            epoch: 4820,
            elastic_active: false,
            base_fee_xcr: "0.0001 XCR".to_owned(),
            fast_pay_min_xcr: "0.0001 XCR".to_owned(),
            contract_min_xcr: "0.0005 XCR".to_owned(),
            pool_min_xcr: "0.0010 XCR".to_owned(),
        });
        snap.update_status = Some(NodeUpdateSummary {
            current_build: 212,
            current_version: "0.5.11".to_owned(),
            latest_seen_build: 212,
            staged_ready_build: 212,
            auto_update_mode: "canary".to_owned(),
            canary_wave: "settled".to_owned(),
            peers_ahead_count: 0,
            total_peers: 6,
        });

        snap.readiness_checks = vec![
            ReadinessCheckRow {
                label: "Directory permissions".to_owned(),
                ok: true,
                detail: "Owner-only permissions verified on wallet and node directories.".to_owned(),
            },
            ReadinessCheckRow {
                label: "Reward routing".to_owned(),
                ok: true,
                detail: "Signed pay_to.policy routing rewards to @sovereign.xcr.".to_owned(),
            },
            ReadinessCheckRow {
                label: "Release authority".to_owned(),
                ok: true,
                detail: "Pinned hybrid release authority active.".to_owned(),
            },
            ReadinessCheckRow {
                label: "Node UDP / RPC".to_owned(),
                ok: true,
                detail: "Live RPC at 127.0.0.1:9401 (epoch 4820, 6 peers).".to_owned(),
            },
            ReadinessCheckRow {
                label: "System UTC clock".to_owned(),
                ok: true,
                detail: "UTC clock synchronized within ±5s consensus tolerance.".to_owned(),
            },
            ReadinessCheckRow {
                label: "Ledger WAL health".to_owned(),
                ok: true,
                detail: "XCRWAL02 header verified (4,820 sealed epochs).".to_owned(),
            },
        ];
        snap.all_ready = true;

        snap.logs = vec![
            LogRow {
                line: "2027-01-02T14:59:10Z INFO  [seal] Epoch 4820 sealed · 27 validators · root 9f2c…a0b7".to_owned(),
                level: "INFO".to_owned(),
            },
            LogRow {
                line: "2027-01-02T14:59:22Z INFO  [ponc] Local compute weight 14200 submitted (4 threads)".to_owned(),
                level: "INFO".to_owned(),
            },
            LogRow {
                line: "2027-01-02T14:59:40Z INFO  [mesh] 6 peers verified (median RTT 31 ms, Cone NAT)".to_owned(),
                level: "INFO".to_owned(),
            },
        ];

        snap.status_feed = LoadState::Ready(NetworkStatusFeed {
            schema_version: 1,
            page_name: "Credits (XCR) Network Status".to_owned(),
            page_url: "https://xcr-credits.net/status/".to_owned(),
            generated_at: "2027-01-02T08:25:00Z".to_owned(),
            overall_status: OverallStatus {
                indicator: "minor".to_owned(),
                label: "Degraded Performance · Remediation Rolling Out".to_owned(),
                description: "Intermittent post-launch epoch-sealing delays are being resolved via v0.5.11. Funds remain 100% safe.".to_owned(),
                funds_safe: true,
                next_update_at: Some("2027-01-02T14:00:00Z".to_owned()),
            },
            banner: Some(StatusBanner {
                show: true,
                level: "warning".to_owned(),
                title: "Network Advisory · Mainnet v0.5.11 Rollout & Upcoming Protocol v2".to_owned(),
                detail: "Funds are 100% safe. Upgrade once to v0.5.11 to enable automatic Tier 2 updates.".to_owned(),
                funds_safe: true,
                link_text: "View status & Protocol v2 notice".to_owned(),
                href: "https://xcr-credits.net/status/".to_owned(),
            }),
            components: vec![
                StatusComponent {
                    id: "consensus-sealing".to_owned(),
                    group: "Core Network".to_owned(),
                    name: "Epoch Sealing & BFT Consensus".to_owned(),
                    description: "60-second epoch committee rotation and PoNC settlement.".to_owned(),
                    status: "degraded_performance".to_owned(),
                    live_signal: "consensus".to_owned(),
                },
                StatusComponent {
                    id: "fast-payments".to_owned(),
                    group: "Core Network".to_owned(),
                    name: "1-RTT Fast Payments".to_owned(),
                    description: "Instant single-owner transfers (~150-250 ms finality).".to_owned(),
                    status: "operational".to_owned(),
                    live_signal: "online".to_owned(),
                },
                StatusComponent {
                    id: "shielded-pool".to_owned(),
                    group: "Core Network".to_owned(),
                    name: "Shielded Pool & Privacy Proofs".to_owned(),
                    description: "Private notes, STARK clean-origin verification, and stealth announcements.".to_owned(),
                    status: "operational".to_owned(),
                    live_signal: "online".to_owned(),
                },
            ],
            daily_history: vec![
                DailyUptimePoint {
                    date: "2027-01-01".to_owned(),
                    status: "degraded".to_owned(),
                    note: "Mainnet Genesis launch; zero lost funds, zero forks.".to_owned(),
                },
                DailyUptimePoint {
                    date: "2027-01-02".to_owned(),
                    status: "degraded".to_owned(),
                    note: "v0.5.11 remediation rollout and gateway wallet API live.".to_owned(),
                },
            ],
            incidents: vec![StatusIncident {
                id: "INC-2027-01-01-STALL".to_owned(),
                title: "Intermittent epoch-sealing delays during post-launch validator churn".to_owned(),
                severity: "SEV-2".to_owned(),
                state: "monitoring".to_owned(),
                impact: "minor".to_owned(),
                funds_safe: true,
                started_at: "2027-01-01T14:00:00Z".to_owned(),
                updated_at: "2027-01-02T08:05:00Z".to_owned(),
                next_update_at: Some("2027-01-02T14:00:00Z".to_owned()),
                resolved_at: None,
                affected_components: vec!["consensus-sealing".to_owned()],
                user_impact: "All funds and finalized balances are 100% safe.".to_owned(),
                operator_action: "Upgrade once to v0.5.11 (build 212).".to_owned(),
                updates: vec![IncidentUpdate {
                    id: "upd-2027-01-02-0800".to_owned(),
                    state: "monitoring".to_owned(),
                    timestamp: "2027-01-02T08:00:00Z".to_owned(),
                    body: "Signed release v0.5.11 (build 212) published; monitoring adoption.".to_owned(),
                }],
                postmortem: Some(IncidentPostmortem {
                    status: "preliminary".to_owned(),
                    root_cause: "Polka-certificate verification mismatch & pre-v0.5.11 auto-restart disabled.".to_owned(),
                    contributing_factors: vec!["Mixed validator builds during initial launch.".to_owned()],
                    preventive_actions: vec!["27-node multi-epoch CI regression test.".to_owned()],
                }),
            }],
            ongoing_work: vec![OngoingWorkItem {
                id: "WORK-V0511-ROLLOUT".to_owned(),
                title: "Mainnet v0.5.11 Stabilization & Auto-Update Rollout".to_owned(),
                status: "in_progress".to_owned(),
                owner_area: "Core Node & Console".to_owned(),
                target: "v0.5.11 (build 212)".to_owned(),
                summary: "Rolling out signed v0.5.11 binaries and Mainnet Tier 2 auto-updates.".to_owned(),
            }],
            protocol_changes: vec![ProtocolChangeItem {
                id: "PROTOCOL-V2".to_owned(),
                name: "Protocol v2 — Signalled Mainnet Upgrade".to_owned(),
                protocol_version: 2,
                phase: "drafted".to_owned(),
                activation_epoch: None,
                activation_display: "TBD after v0.5.11 adoption (>= 85% signalling)".to_owned(),
                funds_guarantee: "Zero-Fund-Loss Guarantee: all balances, shielded notes, and @handles carry over 100% intact.".to_owned(),
                summary: "Epoch-gated protocol upgrade with Bug A3 inactivity leak and ZK hardening.".to_owned(),
                user_actions: vec!["No action required for regular wallet holders.".to_owned()],
                operator_actions: vec!["Upgrade once to v0.5.11.".to_owned()],
                technical_changes: vec!["Quadratic inactivity leak & stale-version eviction.".to_owned()],
                links: vec![StatusLink {
                    label: "Upgrades specification".to_owned(),
                    href: "https://github.com/stkeights/credits/blob/main/docs/UPGRADES.md".to_owned(),
                }],
            }],
            remediations: vec![RemediationItem {
                id: "REM-2027-01-02-STALL".to_owned(),
                date: "2027-01-02".to_owned(),
                timestamp: "2027-01-02T07:56:00Z".to_owned(),
                title: "Mainnet epoch-stall, polka verification & 27-node scaling remediation".to_owned(),
                release: "v0.5.11".to_owned(),
                category: "Consensus & Liveness".to_owned(),
                impact: "Eliminates post-launch seal-agreement deadlocks.".to_owned(),
                summary: "Fixed BFT polka verification and multi-node round-progression timeouts.".to_owned(),
                verification: "Verified with 27-node multi-epoch regression test.".to_owned(),
            }],
        });

        snap.explorer_summary = LoadState::Ready(ExplorerNetworkSummary {
            block_height: Some(4820),
            epoch: Some(4820),
            active_peers: Some(312),
            validators_online: Some(27),
            circulating_xcr: Some("12,450,890.50 XCR".to_owned()),
            total_staked_xcr: Some("4,812.25 XCR burned".to_owned()),
            tx_24h: Some(19_244),
            work_credit_rate: Some("1,420.50 work/XCR".to_owned()),
            network_label: Some("Mainnet".to_owned()),
            raw_updated_at: Some("2027-01-02T14:59:30Z".to_owned()),
        });

        snap.security = SecuritySummary {
            wallet_kind: Some(WalletKind::Encrypted),
            scheme_badge: "Hybrid65 (Schnorr25519+ML-DSA-65)".to_owned(),
            duress_configured: true,
            duress_active: false,
            watch_only: false,
            backup_verified: true,
            daily_limit_label: "250.0000 XCR / day".to_owned(),
            guardian_summary: "1 stateless guardian enrolled".to_owned(),
            owner_only_verified: true,
        };

        snap.last_updated_unix_secs = 1_798_761_600;
        snap.recompute_transparency();
        snap
    }
}

/// Commands sent from the UI thread to [`crate::backend::controller::DesktopController`].
#[derive(Debug)]
pub enum DesktopCommand {
    // UI navigation & preferences
    SetSection(AppSection),
    SetTheme(ThemeMode),
    SetWalletTab(WalletTab),
    SetStatusSubTab(StatusSubTab),
    DismissBanner,
    DismissRecoveryWords,

    // Multi-wallet lifecycle (never interrupts background mining!)
    RefreshWallets,
    SelectWallet {
        path: PathBuf,
    },
    UnlockWallet {
        path: PathBuf,
        passphrase: ZeroizingPassphrase,
    },
    OpenWatchOnly {
        path: PathBuf,
    },
    OpenNodeSeedWallet {
        path: PathBuf,
    },
    LockWallet,
    CreateWallet {
        name: String,
        handle: Option<String>,
        passphrase: ZeroizingPassphrase,
    },
    RecoverWallet {
        name: String,
        recovery_words: ZeroizingPassphrase,
        passphrase: ZeroizingPassphrase,
    },
    ImportWatchOnlyUri {
        name: String,
        uri: String,
    },

    // Wallet transactions & balance refresh
    RefreshWalletData,
    CheckSendRecipient {
        recipient: String,
    },
    SendPayment {
        recipient: String,
        amount_xcr: String,
        memo: String,
        allow_public: bool,
        confirm_lookalike_override: bool,
        passphrase: ZeroizingPassphrase,
    },

    // Strictly local encrypted Address Book CRUD
    SelectContact(Option<String>),
    UpsertContact(AddressBookEntry),
    DeleteContact(String),
    MarkContactVerified {
        contact_id: String,
        address: String,
    },
    ExportAddressBookJson {
        target_path: PathBuf,
    },

    // Local Node & Miner controls
    SetNodeRunMode(NodeRunMode),
    ToggleMiningOnly,
    SetCpuPreset(CpuPreset),
    SetMiningSchedule(MiningScheduleUi),
    SetNetwork(String),
    RefreshReadiness,
    TriggerNodeUpdateCheck,

    // Live public status & explorer feeds
    RefreshStatusFeed,

    // Signed Credits Desktop self-updater
    CheckForAppUpdate,
    DownloadAndStageAppUpdate,
    ApplyAppUpdateAndRestart,
    SnoozeAppUpdateLater,
    SetAutoStageUpdates(bool),

    // Clean application shutdown
    Shutdown,
}

/// Formats an atomic `u64` XCR bit amount (`10^-12 XCR`) with thousands separators and up to 4
/// fractional digits (trimmed cleanly, keeping at least 2 decimals for readability).
pub fn format_xcr_atomic(bits: u64) -> String {
    format_xcr_bits_u128(u128::from(bits))
}

/// Formats a `u128` XCR bit amount (`10^-12 XCR`) cleanly for UI display.
pub fn format_xcr_bits_u128(bits: u128) -> String {
    let whole = bits / BITS_PER_CREDIT;
    let frac = bits % BITS_PER_CREDIT;
    let whole_str = format_with_commas(whole);
    let frac_full = format!("{frac:012}");
    let frac_4 = &frac_full[..4];
    format!("{whole_str}.{frac_4} XCR")
}

/// Formats a byte count into human-readable units (`B`, `KiB`, `MiB`, `GiB`).
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats a byte-per-second throughput rate (`B/s`, `KiB/s`, `MiB/s`).
pub fn format_rate_bps(bps: u64) -> String {
    format!("{}/s", format_bytes(bps))
}

fn format_with_commas(n: u128) -> String {
    let raw = n.to_string();
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(bytes.len() + bytes.len() / 3);
    for (i, &b) in bytes.iter().enumerate() {
        let rem = bytes.len() - i;
        if i > 0 && rem.is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatting_helpers_and_preview_sample_are_well_formed() {
        assert_eq!(format_xcr_atomic(0), "0.0000 XCR");
        assert_eq!(format_xcr_bits_u128(1_250 * BITS_PER_CREDIT + 500_000_000_000), "1,250.5000 XCR");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KiB");
        assert_eq!(format_rate_bps(1_048_576), "1.00 MiB/s");

        let sample = DesktopSnapshot::preview_sample();
        assert!(sample.preview_mode);
        assert_eq!(sample.wallets.len(), 3);
        assert_eq!(sample.contacts.len(), 3);
        assert_eq!(sample.tx_bps_history.len(), SPARKLINE_HISTORY_CAP);
        assert!(sample.local_telemetry.is_some());
        assert!(sample.status_feed.data().is_some());
        assert!(sample.explorer_summary.data().is_some());
        assert!(!sample.transparency.visible_to_network.is_empty());
        assert!(!sample.transparency.strictly_local_private.is_empty());
    }
}
