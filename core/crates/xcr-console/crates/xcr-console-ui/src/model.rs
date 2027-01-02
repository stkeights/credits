// SPDX-License-Identifier: AGPL-3.0-only
//! Shared UI view-model types, tab definitions, action items, and responsive container geometry.

use xcr_console_render::{
    Tone, format_countdown, format_utc_timestamp,
    sanitize_terminal_preserve_spaces as sanitize_display_preserve_spaces,
    sanitize_terminal_text as sanitize_display_text,
};

/// Remaining WOTS+ guardian one-time signature count below which the UI displays a prominent
/// proactive rotation warning (`S5-C4`).
pub const WOTS_LOW_LEAVES_WARNING_THRESHOLD: u32 = 100;

/// Shown on the Network card when the local node is not running.
pub const START_NODE_HINT: &str =
    "Miner/node is not running. Switch to Miner / Node [Tab] and press [1] Start.";

/// Maximum rolling history samples kept in [`DashboardSnapshotView`] sparkline rings.
pub const MAX_DASHBOARD_HISTORY_SAMPLES: usize = 160;

/// Canonical 12-decimal protocol base units per credit (`1 XCR = 10^12 bits`), used solely for
/// floating-point sparkline plotting in [`DashboardSnapshotView::apply_sample`].
const SPARKLINE_BITS_PER_CREDIT: f64 = 1_000_000_000_000.0;

/// Telemetry connection source displayed in the top navigation bar and Network card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectionVia {
    Local,
    Seed,
}

/// Pure zero-I/O network-wide consensus telemetry view model.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetworkMetricsView {
    pub epoch: u64,
    pub supply_bits: u128,
    pub burned_bits: u128,
    pub payments: u64,
    pub peers: u64,
    pub miners: u64,
}

/// Pure zero-I/O wallet balance view model combining public `Account`, Mainnet shielded pool
/// (`pq_pool`), and pending Stealth V3 balances so private-by-default Mainnet users never see
/// `0 XCR` in TUI.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccountBalanceView {
    pub found: bool,
    /// Combined balance (`public_bits + shielded_bits + pending_stealth_bits`).
    pub bits: u128,
    /// Transparent public `Account` balance in bits.
    pub public_bits: u128,
    /// Shielded `pq_pool` unspent balance in bits.
    pub shielded_bits: u128,
    /// Pending / claimed-settling Stealth V3 balance in bits.
    pub pending_stealth_bits: u128,
}

impl AccountBalanceView {
    /// Constructs a public-only balance view.
    #[inline]
    pub const fn public_only(found: bool, public_bits: u128) -> Self {
        let eff = if found { public_bits } else { 0 };
        Self {
            found,
            bits: eff,
            public_bits: eff,
            shielded_bits: 0,
            pending_stealth_bits: 0,
        }
    }

    /// Constructs a combined Mainnet-aware balance view (`Public + Shielded Pool + Pending Stealth`).
    #[inline]
    pub const fn combined(
        public_found: bool,
        public_bits: u128,
        shielded_bits: u128,
        pending_stealth_bits: u128,
    ) -> Self {
        let eff_public = if public_found { public_bits } else { 0 };
        let total = eff_public
            .saturating_add(shielded_bits)
            .saturating_add(pending_stealth_bits);
        Self {
            found: public_found || shielded_bits > 0 || pending_stealth_bits > 0,
            bits: total,
            public_bits: eff_public,
            shielded_bits,
            pending_stealth_bits,
        }
    }

    /// Returns `true` when shielded pool or pending stealth funds contribute to the balance.
    #[inline]
    pub const fn has_private_breakdown(self) -> bool {
        self.shielded_bits > 0 || self.pending_stealth_bits > 0
    }

    /// Effective combined balance in bits (always `>= public_bits + shielded_bits + pending_stealth_bits`).
    #[inline]
    pub const fn effective_total_bits(self) -> u128 {
        let summed = self
            .public_bits
            .saturating_add(self.shielded_bits)
            .saturating_add(self.pending_stealth_bits);
        if summed > self.bits {
            summed
        } else {
            self.bits
        }
    }
}

/// Pure zero-I/O local node lifecycle status view model (zero OS socket or filesystem types).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeStatusView {
    pub running: bool,
    pub pid: Option<u32>,
    pub network: String,
    pub reward_line: String,
    pub rpc: Option<String>,
}

/// Single telemetry poll sample applied to a [`DashboardSnapshotView`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DashboardSampleView {
    pub network_name: String,
    pub node_status: NodeStatusView,
    pub net: Option<NetworkMetricsView>,
    pub via: Option<ConnectionVia>,
    pub account: Option<AccountBalanceView>,
    pub log_lines: Vec<String>,
    pub outdated_notice: Option<String>,
}

/// Pure zero-I/O accumulated dashboard telemetry snapshot consumed by
/// [`crate::build_dashboard_canvas`] and [`crate::build_dashboard_canvas_with_extras`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DashboardSnapshotView {
    pub network_name: String,
    pub node_status: NodeStatusView,
    pub net: Option<NetworkMetricsView>,
    pub via: Option<ConnectionVia>,
    pub account: Option<AccountBalanceView>,
    pub log_lines: Vec<String>,
    pub outdated_notice: Option<String>,
    pub balance_history: Vec<f64>,
    pub peer_history: Vec<f64>,
    pub readings: usize,
    pub session_start_bits: Option<u128>,
}

impl DashboardSnapshotView {
    /// Creates an empty offline snapshot for `network_name` (sanitized for terminal display).
    pub fn empty(network_name: impl Into<String>) -> Self {
        let clean_net = sanitize_display_text(&network_name.into());
        Self {
            node_status: NodeStatusView {
                running: false,
                pid: None,
                network: clean_net.clone(),
                reward_line: "Rewards go to the node's own wallet.".to_owned(),
                rpc: None,
            },
            network_name: clean_net,
            net: None,
            via: None,
            account: None,
            log_lines: Vec::new(),
            outdated_notice: None,
            balance_history: Vec::new(),
            peer_history: Vec::new(),
            readings: 0,
            session_start_bits: None,
        }
    }

    /// Applies one telemetry sample in-memory and updates rolling sparkline histories (zero I/O).
    pub fn apply_sample(&mut self, data: DashboardSampleView) {
        self.readings = self.readings.saturating_add(1);
        self.network_name = data.network_name;
        self.node_status = data.node_status;
        self.net = data.net;
        self.via = data.via;
        self.account = data.account;
        self.log_lines = data.log_lines;
        self.outdated_notice = data.outdated_notice;

        let peer_sample = match data.net {
            Some(n) => n.peers as f64,
            None => 0.0,
        };
        push_history_capped(&mut self.peer_history, peer_sample);

        if let Some(acc) = data.account {
            let _ = self.session_start_bits.get_or_insert(acc.bits);
            push_history_capped(
                &mut self.balance_history,
                (acc.bits as f64) / SPARKLINE_BITS_PER_CREDIT,
            );
        }
    }

    /// Returns saturating session earnings in `bits` since the first balance reading.
    #[inline]
    pub const fn earned_bits(&self, current_bits: u128) -> u128 {
        match self.session_start_bits {
            Some(start) => current_bits.saturating_sub(start),
            None => 0,
        }
    }
}

fn push_history_capped(buf: &mut Vec<f64>, val: f64) {
    if buf.len() >= MAX_DASHBOARD_HISTORY_SAMPLES {
        buf.remove(0);
    }
    buf.push(val);
}

/// Active top-level dashboard tab (`Wallet` or `Node`), switchable live with `[Tab]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppTab {
    Wallet,
    Node,
}

impl AppTab {
    pub const fn toggle(self) -> Self {
        match self {
            Self::Wallet => Self::Node,
            Self::Node => Self::Wallet,
        }
    }
}

/// Compact contextual footer actions for the unlocked Wallet tab (`Identity::Open`).
pub const WALLET_ACTIONS: &[(&str, &str)] = &[
    ("s", "Send"),
    ("r", "Receive"),
    ("h", "History"),
    ("z", "Shielded"),
    ("v", "Vault"),
    ("b", "Hide"),
    ("?", "Commands"),
    ("q", "Quit"),
];

/// State-aware Wallet footer actions when no wallet exists yet (`Identity::Missing`).
pub const WALLET_ACTIONS_MISSING: &[(&str, &str)] = &[
    ("c", "Create"),
    ("p", "Profiles"),
    ("i", "Readiness"),
    ("?", "Commands"),
    ("q", "Quit"),
];

/// State-aware Wallet footer actions while the wallet is locked (`Identity::Locked`).
pub const WALLET_ACTIONS_LOCKED: &[(&str, &str)] = &[
    ("u", "Unlock"),
    ("p", "Profiles"),
    ("v", "Verify"),
    ("b", "Hide"),
    ("?", "Commands"),
    ("q", "Quit"),
];

/// Compact contextual footer actions for the Node tab.
pub const NODE_ACTIONS: &[(&str, &str)] = &[
    ("1", "Start"),
    ("2", "Stop"),
    ("3", "Network"),
    ("l", "Logs"),
    ("i", "Readiness"),
    ("r", "Refresh"),
    ("?", "Commands"),
    ("q", "Quit"),
];

pub const fn actions_for_tab(tab: AppTab) -> &'static [(&'static str, &'static str)] {
    match tab {
        AppTab::Wallet => WALLET_ACTIONS,
        AppTab::Node => NODE_ACTIONS,
    }
}

/// Returns state-aware footer actions for the Wallet tab matching [`Identity`].
pub const fn actions_for_wallet(who: &Identity) -> &'static [(&'static str, &'static str)] {
    match who {
        Identity::Missing => WALLET_ACTIONS_MISSING,
        Identity::Locked => WALLET_ACTIONS_LOCKED,
        Identity::Open { .. } => WALLET_ACTIONS,
    }
}

/// Current session wallet unlock state.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Identity {
    Missing,
    Locked,
    Open { text: String },
}

/// A line inside a floating modal card.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum DialogLine {
    Blank,
    Text(String),
    Muted(String),
    Chip(Tone, String),
    KeyVal(String, String),
    Address(String),
    Code(String),
}

/// Optional interactive text / secret input well rendered inside a floating modal.
#[derive(Clone, Copy, Debug)]
pub struct ModalInput<'a> {
    pub label: &'a str,
    pub value: &'a str,
    pub secret: bool,
    pub placeholder: &'a str,
    /// Optional 0-indexed character cursor offset inside `value` (`None` places cursor at end).
    pub cursor: Option<usize>,
}

/// Active account signature scheme displayed on the Wallet dashboard and PQ rotation modal (`S5-E5`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum AccountSignatureScheme {
    /// Genesis default hybrid signature scheme (Schnorr-25519 + ML-DSA-65).
    #[default]
    HybridMlDsa65,
    /// Post-lattice hash-based signature scheme (`0x07`, FIPS 205 SLH-DSA-SHAKE-256s).
    SlhDsa256s,
}

impl AccountSignatureScheme {
    /// Human-readable full scheme badge label.
    #[inline]
    pub const fn badge_label(self) -> &'static str {
        match self {
            Self::HybridMlDsa65 => "Hybrid ML-DSA-65",
            Self::SlhDsa256s => "SLH-DSA-256s (Post-Lattice)",
        }
    }

    /// Compact scheme badge label for tight terminals.
    #[inline]
    pub const fn compact_badge_label(self) -> &'static str {
        match self {
            Self::HybridMlDsa65 => "ML-DSA-65",
            Self::SlhDsa256s => "SLH-DSA-256s",
        }
    }

    /// Semantic display tone for the signature scheme badge.
    #[inline]
    pub const fn tone(self) -> Tone {
        match self {
            Self::HybridMlDsa65 => Tone::Primary,
            Self::SlhDsa256s => Tone::Success,
        }
    }

    /// Returns `true` when the account has migrated to hash-based post-lattice `SLH-DSA-256s`.
    #[inline]
    pub const fn is_post_lattice(self) -> bool {
        matches!(self, Self::SlhDsa256s)
    }
}

/// Guardian protection status surfaced on the Wallet dashboard and Guardian modal (`S5-C4`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum GuardianDisplayStatus {
    /// No guardian key registered for this wallet.
    #[default]
    None,
    /// Stateless 1,000-year `SLH-DSA-256s` guardian (`StatelessGuardianKey`, unlimited signatures).
    StatelessSlhDsa256s {
        /// Optional untrusted fingerprint or device label (sanitized before display).
        label: Option<String>,
    },
    /// Legacy height-10 WOTS+ Merkle-tree guardian (`1,024` total one-time signatures).
    LegacyWots {
        /// Remaining unused one-time WOTS+ signature leaves.
        remaining_leaves: u32,
        /// Total WOTS+ tree capacity (typically `1_024`).
        total_leaves: u32,
    },
}

impl GuardianDisplayStatus {
    /// Returns `true` when a legacy WOTS+ guardian has fewer than
    /// [`WOTS_LOW_LEAVES_WARNING_THRESHOLD`] (`100`) leaves left and should rotate proactively
    /// to [`GuardianDisplayStatus::StatelessSlhDsa256s`].
    #[inline]
    pub const fn needs_rotation_warning(&self) -> bool {
        matches!(
            self,
            Self::LegacyWots {
                remaining_leaves,
                ..
            } if *remaining_leaves < WOTS_LOW_LEAVES_WARNING_THRESHOLD
        )
    }

    /// Semantic badge tone for this guardian status.
    #[inline]
    pub const fn tone(&self) -> Tone {
        match self {
            Self::None => Tone::Neutral,
            Self::StatelessSlhDsa256s { .. } => Tone::Success,
            Self::LegacyWots {
                remaining_leaves: 0,
                ..
            } => Tone::Danger,
            Self::LegacyWots {
                remaining_leaves, ..
            } if *remaining_leaves < WOTS_LOW_LEAVES_WARNING_THRESHOLD => Tone::Warning,
            Self::LegacyWots { .. } => Tone::Primary,
        }
    }

    /// Sanitized full guardian badge text for dashboard and modal surfaces.
    pub fn badge_label(&self) -> String {
        match self {
            Self::None => "Guardian: None".to_owned(),
            Self::StatelessSlhDsa256s { label } => {
                let clean = label
                    .as_deref()
                    .map(sanitize_display_text)
                    .filter(|s| !s.is_empty());
                match clean {
                    Some(lbl) => format!("Stateless SLH-DSA-256s ({lbl})"),
                    None => "Stateless SLH-DSA-256s".to_owned(),
                }
            }
            Self::LegacyWots {
                remaining_leaves: 0,
                total_leaves,
            } => format!("WOTS+ EXHAUSTED (0/{total_leaves}) — [g] rotate"),
            Self::LegacyWots {
                remaining_leaves,
                total_leaves,
            } if *remaining_leaves < WOTS_LOW_LEAVES_WARNING_THRESHOLD => {
                format!("WOTS+ LOW ({remaining_leaves}/{total_leaves} leaves) — [g] rotate")
            }
            Self::LegacyWots {
                remaining_leaves,
                total_leaves,
            } => format!("WOTS+ ({remaining_leaves}/{total_leaves} leaves)"),
        }
    }

    /// Compact guardian status label for narrow viewports.
    pub fn compact_badge_label(&self) -> String {
        match self {
            Self::None => "No guardian".to_owned(),
            Self::StatelessSlhDsa256s { .. } => "Stateless SLH-DSA-256s".to_owned(),
            Self::LegacyWots {
                remaining_leaves: 0,
                ..
            } => "WOTS+ 0 leaves! [g]".to_owned(),
            Self::LegacyWots {
                remaining_leaves, ..
            } if *remaining_leaves < WOTS_LOW_LEAVES_WARNING_THRESHOLD => {
                format!("WOTS+ LOW {remaining_leaves} left [g]")
            }
            Self::LegacyWots {
                remaining_leaves,
                total_leaves,
            } => format!("WOTS+ {remaining_leaves}/{total_leaves}"),
        }
    }
}

/// Post-lattice PQ signing, escape-key policy, and guardian state surfaced on the Wallet tab
/// (`S5-E5`, `S5-C4`). All fields default safely for backwards compatibility.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletSecurityStatus {
    /// Active on-chain account signature scheme.
    pub signature_scheme: AccountSignatureScheme,
    /// `true` once the account has rotated onto a newer signing key while preserving its
    /// persistent on-chain `account_address`.
    pub key_rotated: bool,
    /// Optional explicit persistent `account_address` displayed after key rotation (sanitized).
    pub rotated_account_address: Option<String>,
    /// `true` when a hash-based escape key is registered on-chain.
    pub escape_key_registered: bool,
    /// `true` when `--escape-only` policy is active (requiring `[e] Escape key` rotation).
    pub escape_signed_only: bool,
    /// Active guardian status (`None`, `StatelessSlhDsa256s`, or legacy `LegacyWots`).
    pub guardian: GuardianDisplayStatus,
}

/// Pre-genesis Testnet → Mainnet automatic cutover status banner for the Node tab (`CRIT-1`).
///
/// Pure zero-I/O value type: callers supply the current Unix clock or standby evaluation rather
/// than reading `SystemTime::now()` inside `xcr-console-ui`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum CutoverStatus {
    /// No cutover banner (already post-genesis live Mainnet, or LocalDevnet).
    #[default]
    Inactive,
    /// Pre-genesis countdown toward automatic Mainnet launch (`2027-01-01T00:00:00Z`).
    Countdown {
        /// Seconds remaining until `target_unix`.
        seconds_remaining: u64,
        /// Mainnet Genesis Unix timestamp (`1_798_761_600`).
        target_unix: u64,
        /// `true` when automatic Testnet → Mainnet cutover is armed for this node.
        auto_cutover_armed: bool,
        /// Optional custom target timestamp label (sanitized; defaults to UTC timestamp).
        target_label: Option<String>,
    },
    /// Genesis timestamp reached; waiting for the first verifiable public Bitcoin crossing header.
    AwaitingBeacon {
        /// Mainnet Genesis Unix timestamp (`1_798_761_600`).
        target_unix: u64,
        /// `true` when automatic cutover is armed and watching the beacon.
        auto_cutover_armed: bool,
    },
    /// Automatic Testnet → Mainnet cutover has completed.
    CutoverComplete {
        /// Optional sanitized status summary (e.g. genesis anchor / block height).
        detail: Option<String>,
    },
}

impl CutoverStatus {
    /// Derives a deterministic pre-genesis cutover status from an explicit Unix timestamp
    /// (zero wall-clock I/O inside `xcr-console-ui`).
    pub fn from_unix_clock(
        now_unix: u64,
        genesis_unix: u64,
        network_name: &str,
        auto_cutover_armed: bool,
    ) -> Self {
        let net = sanitize_display_text(network_name).to_ascii_lowercase();
        if matches!(net.as_str(), "local" | "devnet" | "localdevnet") {
            return Self::Inactive;
        }
        if now_unix < genesis_unix {
            return Self::Countdown {
                seconds_remaining: genesis_unix - now_unix,
                target_unix: genesis_unix,
                auto_cutover_armed,
                target_label: None,
            };
        }
        if matches!(net.as_str(), "testnet" | "practice" | "testnet-beta") {
            return Self::AwaitingBeacon {
                target_unix: genesis_unix,
                auto_cutover_armed,
            };
        }
        Self::Inactive
    }

    /// Returns sanitized `(tone, chip_label, banner_detail)` when a cutover banner should be
    /// displayed on the Node tab, or `None` when [`Self::Inactive`].
    pub fn banner_parts(&self, compact: bool) -> Option<(Tone, &'static str, String)> {
        match self {
            Self::Inactive => None,
            Self::Countdown {
                seconds_remaining,
                target_unix,
                auto_cutover_armed,
                target_label,
            } => {
                let tone = if *auto_cutover_armed {
                    Tone::Primary
                } else {
                    Tone::Warning
                };
                let chip = if *auto_cutover_armed {
                    "AUTO-CUTOVER"
                } else {
                    "PRE-GENESIS"
                };
                let countdown = format_countdown(*seconds_remaining);
                let target = target_label
                    .as_deref()
                    .map(sanitize_display_text)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format_utc_timestamp(*target_unix));
                let detail = if compact {
                    format!("Testnet → Mainnet in {countdown}")
                } else if *auto_cutover_armed {
                    format!("Testnet → Mainnet in {countdown} · target {target}")
                } else {
                    format!("Testnet → Mainnet in {countdown} · target {target} · manual switch")
                };
                Some((tone, chip, detail))
            }
            Self::AwaitingBeacon {
                target_unix,
                auto_cutover_armed,
            } => {
                let chip = if *auto_cutover_armed {
                    "CUTOVER READY"
                } else {
                    "GENESIS OPEN"
                };
                let detail = if compact {
                    "Mainnet open · awaiting BTC beacon".to_owned()
                } else {
                    format!(
                        "Mainnet Genesis window open ({}) · awaiting Bitcoin crossing beacon",
                        format_utc_timestamp(*target_unix)
                    )
                };
                Some((Tone::Warning, chip, detail))
            }
            Self::CutoverComplete { detail } => {
                let clean = detail
                    .as_deref()
                    .map(sanitize_display_text)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| {
                        if compact {
                            "Testnet → Mainnet live".to_owned()
                        } else {
                            "Automatic Testnet → Mainnet cutover complete.".to_owned()
                        }
                    });
                Some((Tone::Success, "MAINNET LIVE", clean))
            }
        }
    }
}

/// Extended zero-I/O dashboard metadata passed to [`crate::build_dashboard_canvas_with_extras`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DashboardExtras {
    /// Post-lattice PQ signing scheme, escape-key policy, and guardian status for the Wallet tab.
    pub wallet_security: WalletSecurityStatus,
    /// Pre-genesis Testnet → Mainnet automatic cutover status banner for the Node tab.
    pub cutover: CutoverStatus,
    /// Privacy toggle (`b` / `*`) masking all wallet XCR balances with `•••••• XCR`.
    pub hide_balance: bool,
    /// `true` when rendered inside the native desktop application container (system-tray mode).
    pub desktop_container: bool,
}

/// Owned, pre-sanitized modal specification convertible to [`ModalView`] via [`ModalSpec::as_view`].
#[derive(Clone, Debug)]
pub struct ModalSpec {
    pub title: String,
    pub tone: Tone,
    pub lines: Vec<DialogLine>,
    pub input_label: Option<String>,
    pub input_value: String,
    pub input_secret: bool,
    pub input_placeholder: String,
    pub footer_hint: String,
    pub scroll: usize,
}

impl ModalSpec {
    /// Borrows this owned specification as a [`ModalView`] ready for [`crate::overlay_modal`].
    pub fn as_view(&self) -> ModalView<'_> {
        ModalView {
            title: &self.title,
            tone: self.tone,
            lines: &self.lines,
            input: self.input_label.as_deref().map(|label| ModalInput {
                label,
                value: &self.input_value,
                secret: self.input_secret,
                placeholder: &self.input_placeholder,
                cursor: None,
            }),
            footer_hint: &self.footer_hint,
            scroll: self.scroll,
        }
    }

    pub(crate) fn sanitized_input_value(raw: &str) -> String {
        sanitize_display_preserve_spaces(raw)
    }
}

/// Specification for `overlay_modal`.
pub struct ModalView<'a> {
    pub title: &'a str,
    pub tone: Tone,
    pub lines: &'a [DialogLine],
    pub input: Option<ModalInput<'a>>,
    pub footer_hint: &'a str,
    /// Top visible body row offset for scrollable list/text modals.
    pub scroll: usize,
}

/// Computes `(container_x, container_w)` for `cols`.
pub fn container_bounds(cols: usize) -> (usize, usize) {
    if cols >= 124 {
        let cw = (cols - 14).min(132);
        ((cols - cw) / 2, cw)
    } else if cols >= 84 {
        (2, cols - 4)
    } else {
        (0, cols)
    }
}

/// Number of columns per row inside the sleek 1–2 line contextual footer for a given `inner_w`.
pub fn action_cols_per_row(inner_w: usize, item_count: usize) -> usize {
    if item_count == 0 {
        return 1;
    }
    if inner_w >= item_count * 13 {
        item_count
    } else if inner_w >= 56 {
        item_count.div_ceil(2).max(4)
    } else {
        4.min(item_count)
    }
}

/// Rows needed for the sleek borderless 1–2 line contextual action footer.
pub(crate) fn action_rows_needed(inner_w: usize, item_count: usize) -> usize {
    let cols_per_row = action_cols_per_row(inner_w, item_count);
    item_count.div_ceil(cols_per_row).clamp(1, 2)
}
