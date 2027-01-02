// SPDX-License-Identifier: AGPL-3.0-only
//! Zero-dependency pure-Rust JSON value parser and typed decoders for:
//! - `https://xcr-credits.net/status/summary.json` (`NetworkStatusFeed`)
//! - `https://live.xcr-credits.net/api/explorer` (`ExplorerNetworkSummary`)

/// Maximum JSON payload size accepted (`2 MiB`).
pub const MAX_JSON_INPUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_JSON_DEPTH: usize = 64;

/// Generic asynchronous resource loading state used across live network views.
#[derive(Clone, Debug, PartialEq)]
pub enum LoadState<T> {
    Loading,
    Ready(T),
    Error { message: String, cached: Option<T> },
}

impl<T> LoadState<T> {
    /// Returns the latest available value (live or cached fallback).
    pub fn data(&self) -> Option<&T> {
        match self {
            Self::Loading => None,
            Self::Ready(v) => Some(v),
            Self::Error { cached, .. } => cached.as_ref(),
        }
    }

    /// Returns `true` while initial loading is in progress.
    pub const fn is_loading(&self) -> bool {
        matches!(self, Self::Loading)
    }

    /// Returns the error message if the last refresh failed.
    pub fn error_message(&self) -> Option<&str> {
        match self {
            Self::Error { message, .. } => Some(message.as_str()),
            _ => None,
        }
    }
}

/// Zero-dependency RFC 8259 JSON DOM value.
#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    /// Parses a UTF-8 JSON document into a [`JsonValue`].
    pub fn parse(input: &str) -> Result<Self, String> {
        if input.len() > MAX_JSON_INPUT_BYTES {
            return Err("JSON payload exceeds 2 MiB limit.".to_owned());
        }
        let mut parser = JsonParser::new(input);
        let value = parser.parse_value(0)?;
        parser.skip_ws();
        if !parser.is_eof() {
            return Err(format!("Unexpected trailing JSON input at byte {}", parser.pos));
        }
        Ok(value)
    }

    pub fn get(&self, key: &str) -> Option<&Self> {
        let Self::Object(entries) = self else {
            return None;
        };
        entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Number(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(n) if n.is_finite() && *n >= 0.0 => Some(*n as u64),
            Self::String(s) => s.trim().parse::<u64>().ok(),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded.".to_owned());
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| "Unexpected end of JSON input.".to_owned())?;
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.expect_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.expect_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.expect_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonValue::Number),
            other => Err(format!(
                "Unexpected byte 0x{other:02x} in JSON at position {}",
                self.pos
            )),
        }
    }

    fn expect_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("Invalid JSON literal at byte {}", self.pos))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("Expected JSON object key string at byte {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("Expected ':' after object key at byte {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(entries));
                }
                _ => {
                    return Err(format!(
                        "Expected ',' or '}}' in JSON object at byte {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    return Err(format!(
                        "Expected ',' or ']' in JSON array at byte {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while !self.is_eof() {
            let start = self.pos;
            while let Some(&b) = self.bytes.get(self.pos) {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            if self.pos > start {
                let seg = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "Invalid UTF-8 inside JSON string.".to_owned())?;
                out.push_str(seg);
            }
            let Some(b) = self.peek() else {
                return Err("Unterminated JSON string.".to_owned());
            };
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err("Unescaped control character in JSON string.".to_owned());
            }
            // Backslash escape
            self.pos += 1;
            let esc = self
                .peek()
                .ok_or_else(|| "Unterminated escape in JSON string.".to_owned())?;
            self.pos += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000c}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    let code = self.parse_hex4()?;
                    if (0xD800..=0xDBFF).contains(&code) {
                        if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                            return Err("Missing low surrogate in JSON \\u escape.".to_owned());
                        }
                        self.pos += 2;
                        let low = self.parse_hex4()?;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return Err("Invalid low surrogate in JSON \\u escape.".to_owned());
                        }
                        let combined = 0x10000
                            + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                        let ch = char::from_u32(combined)
                            .ok_or_else(|| "Invalid Unicode surrogate scalar.".to_owned())?;
                        out.push(ch);
                    } else if (0xDC00..=0xDFFF).contains(&code) {
                        return Err("Unpaired low surrogate in JSON string.".to_owned());
                    } else {
                        let ch = char::from_u32(u32::from(code))
                            .ok_or_else(|| "Invalid Unicode escape.".to_owned())?;
                        out.push(ch);
                    }
                }
                _ => return Err("Unsupported escape sequence in JSON string.".to_owned()),
            }
        }
        Err("Unterminated JSON string.".to_owned())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "Truncated \\uXXXX escape in JSON string.".to_owned())?;
        self.pos += 4;
        let hex = std::str::from_utf8(slice).map_err(|_| "Invalid hex in \\uXXXX.".to_owned())?;
        u16::from_str_radix(hex, 16).map_err(|_| "Invalid hex digit in \\uXXXX.".to_owned())
    }

    fn parse_number(&mut self) -> Result<f64, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("Invalid JSON number at byte {start}")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err(format!("Invalid JSON fraction at byte {}", self.pos));
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return Err(format!("Invalid JSON exponent at byte {}", self.pos));
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "Invalid UTF-8 in JSON number.".to_owned())?;
        let n = s
            .parse::<f64>()
            .map_err(|_| format!("Invalid floating-point number '{s}'"))?;
        if !n.is_finite() {
            return Err(format!("Non-finite JSON number '{s}'"));
        }
        Ok(n)
    }
}

// ============================================================================================== //
// Live Status Feed (`https://xcr-credits.net/status/summary.json`)                              //
// ============================================================================================== //

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverallStatus {
    pub indicator: String,
    pub label: String,
    pub description: String,
    pub funds_safe: bool,
    pub next_update_at: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusBanner {
    pub show: bool,
    pub level: String,
    pub title: String,
    pub detail: String,
    pub funds_safe: bool,
    pub link_text: String,
    pub href: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusComponent {
    pub id: String,
    pub group: String,
    pub name: String,
    pub description: String,
    pub status: String,
    pub live_signal: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DailyUptimePoint {
    pub date: String,
    pub status: String,
    pub note: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncidentUpdate {
    pub id: String,
    pub state: String,
    pub timestamp: String,
    pub body: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncidentPostmortem {
    pub status: String,
    pub root_cause: String,
    pub contributing_factors: Vec<String>,
    pub preventive_actions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusIncident {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub state: String,
    pub impact: String,
    pub funds_safe: bool,
    pub started_at: String,
    pub updated_at: String,
    pub next_update_at: Option<String>,
    pub resolved_at: Option<String>,
    pub affected_components: Vec<String>,
    pub user_impact: String,
    pub operator_action: String,
    pub updates: Vec<IncidentUpdate>,
    pub postmortem: Option<IncidentPostmortem>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OngoingWorkItem {
    pub id: String,
    pub title: String,
    pub status: String,
    pub owner_area: String,
    pub target: String,
    pub summary: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusLink {
    pub label: String,
    pub href: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolChangeItem {
    pub id: String,
    pub name: String,
    pub protocol_version: u32,
    pub phase: String,
    pub activation_epoch: Option<u64>,
    pub activation_display: String,
    pub funds_guarantee: String,
    pub summary: String,
    pub user_actions: Vec<String>,
    pub operator_actions: Vec<String>,
    pub technical_changes: Vec<String>,
    pub links: Vec<StatusLink>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemediationItem {
    pub id: String,
    pub date: String,
    pub timestamp: String,
    pub title: String,
    pub release: String,
    pub category: String,
    pub impact: String,
    pub summary: String,
    pub verification: String,
}

/// Complete decoded status feed from `https://xcr-credits.net/status/summary.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkStatusFeed {
    pub schema_version: u32,
    pub page_name: String,
    pub page_url: String,
    pub generated_at: String,
    pub overall_status: OverallStatus,
    pub banner: Option<StatusBanner>,
    pub components: Vec<StatusComponent>,
    pub daily_history: Vec<DailyUptimePoint>,
    pub incidents: Vec<StatusIncident>,
    pub ongoing_work: Vec<OngoingWorkItem>,
    pub protocol_changes: Vec<ProtocolChangeItem>,
    pub remediations: Vec<RemediationItem>,
}

impl NetworkStatusFeed {
    /// Decodes a canonical `summary.json` document into [`NetworkStatusFeed`].
    pub fn parse_json(raw: &str) -> Result<Self, String> {
        let root = JsonValue::parse(raw)?;
        let schema_version = root
            .get("schema_version")
            .and_then(JsonValue::as_u64)
            .unwrap_or(1) as u32;

        let page = root.get("page");
        let page_name = page
            .and_then(|p| p.get("name"))
            .and_then(JsonValue::as_str)
            .unwrap_or("Credits (XCR) Network Status")
            .to_owned();
        let page_url = page
            .and_then(|p| p.get("url"))
            .and_then(JsonValue::as_str)
            .unwrap_or("https://xcr-credits.net/status/")
            .to_owned();
        let generated_at = root
            .get("generated_at")
            .and_then(JsonValue::as_str)
            .or_else(|| page.and_then(|p| p.get("updated_at")).and_then(JsonValue::as_str))
            .unwrap_or("")
            .to_owned();

        let status_obj = root
            .get("status")
            .or_else(|| root.get("overall_status"))
            .ok_or_else(|| "Missing `status` section in status feed JSON.".to_owned())?;
        let overall_status = OverallStatus {
            indicator: str_field(status_obj, "indicator"),
            label: str_field(status_obj, "label"),
            description: str_field(status_obj, "description"),
            funds_safe: status_obj
                .get("funds_safe")
                .and_then(JsonValue::as_bool)
                .unwrap_or(true),
            next_update_at: opt_str_field(status_obj, "next_update_at"),
        };

        let banner = root.get("banner").map(|b| StatusBanner {
            show: b.get("show").and_then(JsonValue::as_bool).unwrap_or(false),
            level: str_field(b, "level"),
            title: str_field(b, "title"),
            detail: str_field(b, "detail"),
            funds_safe: b.get("funds_safe").and_then(JsonValue::as_bool).unwrap_or(true),
            link_text: str_field(b, "link_text"),
            href: str_field(b, "href"),
        });

        let components = arr_field(&root, "components")
            .iter()
            .map(|c| StatusComponent {
                id: str_field(c, "id"),
                group: str_field(c, "group"),
                name: str_field(c, "name"),
                description: str_field(c, "description"),
                status: str_field(c, "status"),
                live_signal: str_field(c, "live_signal"),
            })
            .collect();

        let daily_history = arr_field(&root, "daily_history")
            .iter()
            .map(|d| DailyUptimePoint {
                date: str_field(d, "date"),
                status: str_field(d, "status"),
                note: str_field(d, "note"),
            })
            .collect();

        let incidents = arr_field(&root, "incidents")
            .iter()
            .map(|inc| {
                let updates = arr_field(inc, "updates")
                    .iter()
                    .map(|u| IncidentUpdate {
                        id: str_field(u, "id"),
                        state: str_field(u, "state"),
                        timestamp: str_field(u, "timestamp"),
                        body: str_field(u, "body"),
                    })
                    .collect();
                let postmortem = inc.get("postmortem").and_then(|pm| {
                    if matches!(pm, JsonValue::Null) {
                        None
                    } else {
                        Some(IncidentPostmortem {
                            status: str_field(pm, "status"),
                            root_cause: str_field(pm, "root_cause"),
                            contributing_factors: str_list_field(pm, "contributing_factors"),
                            preventive_actions: str_list_field(pm, "preventive_actions"),
                        })
                    }
                });
                StatusIncident {
                    id: str_field(inc, "id"),
                    title: str_field(inc, "title"),
                    severity: str_field(inc, "severity"),
                    state: str_field(inc, "state"),
                    impact: str_field(inc, "impact"),
                    funds_safe: inc
                        .get("funds_safe")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(true),
                    started_at: str_field(inc, "started_at"),
                    updated_at: str_field(inc, "updated_at"),
                    next_update_at: opt_str_field(inc, "next_update_at"),
                    resolved_at: opt_str_field(inc, "resolved_at"),
                    affected_components: str_list_field(inc, "affected_components"),
                    user_impact: str_field(inc, "user_impact"),
                    operator_action: str_field(inc, "operator_action"),
                    updates,
                    postmortem,
                }
            })
            .collect();

        let ongoing_work = arr_field(&root, "ongoing_work")
            .iter()
            .map(|w| OngoingWorkItem {
                id: str_field(w, "id"),
                title: str_field(w, "title"),
                status: str_field(w, "status"),
                owner_area: str_field(w, "owner_area"),
                target: str_field(w, "target"),
                summary: str_field(w, "summary"),
            })
            .collect();

        let protocol_changes = arr_field(&root, "protocol_changes")
            .iter()
            .map(|pc| {
                let links = arr_field(pc, "links")
                    .iter()
                    .map(|l| StatusLink {
                        label: str_field(l, "label"),
                        href: str_field(l, "href"),
                    })
                    .collect();
                ProtocolChangeItem {
                    id: str_field(pc, "id"),
                    name: str_field(pc, "name"),
                    protocol_version: pc
                        .get("protocol_version")
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(1) as u32,
                    phase: str_field(pc, "phase"),
                    activation_epoch: pc.get("activation_epoch").and_then(JsonValue::as_u64),
                    activation_display: str_field(pc, "activation_display"),
                    funds_guarantee: str_field(pc, "funds_guarantee"),
                    summary: str_field(pc, "summary"),
                    user_actions: str_list_field(pc, "user_actions"),
                    operator_actions: str_list_field(pc, "operator_actions"),
                    technical_changes: str_list_field(pc, "technical_changes"),
                    links,
                }
            })
            .collect();

        let remediations = arr_field(&root, "remediations")
            .iter()
            .map(|r| RemediationItem {
                id: str_field(r, "id"),
                date: str_field(r, "date"),
                timestamp: str_field(r, "timestamp"),
                title: str_field(r, "title"),
                release: str_field(r, "release"),
                category: str_field(r, "category"),
                impact: str_field(r, "impact"),
                summary: str_field(r, "summary"),
                verification: str_field(r, "verification"),
            })
            .collect();

        Ok(Self {
            schema_version,
            page_name,
            page_url,
            generated_at,
            overall_status,
            banner,
            components,
            daily_history,
            incidents,
            ongoing_work,
            protocol_changes,
            remediations,
        })
    }
}

// ============================================================================================== //
// Public Gateway Explorer Summary (`https://live.xcr-credits.net/api/explorer`)                  //
// ============================================================================================== //

/// Graceful partial summary parsed from `https://live.xcr-credits.net/api/explorer`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExplorerNetworkSummary {
    pub block_height: Option<u64>,
    pub epoch: Option<u64>,
    pub active_peers: Option<u64>,
    pub validators_online: Option<u64>,
    pub circulating_xcr: Option<String>,
    pub total_staked_xcr: Option<String>,
    pub tx_24h: Option<u64>,
    pub work_credit_rate: Option<String>,
    pub network_label: Option<String>,
    pub raw_updated_at: Option<String>,
}

impl ExplorerNetworkSummary {
    /// Parses a public explorer JSON payload, tolerating flat or nested object shapes so minor
    /// gateway schema evolutions never break the desktop status view.
    pub fn parse_json(raw: &str) -> Result<Self, String> {
        let root = JsonValue::parse(raw)?;
        let scopes: Vec<&JsonValue> = [
            Some(&root),
            root.get("network"),
            root.get("chain"),
            root.get("stats"),
            root.get("metrics"),
            root.get("telemetry"),
            root.get("summary"),
        ]
        .into_iter()
        .flatten()
        .collect();

        let pick_u64 = |keys: &[&str]| -> Option<u64> {
            for scope in &scopes {
                for &k in keys {
                    if let Some(v) = scope.get(k).and_then(JsonValue::as_u64) {
                        return Some(v);
                    }
                }
            }
            None
        };

        let pick_display = |keys: &[&str]| -> Option<String> {
            for scope in &scopes {
                for &k in keys {
                    if let Some(val) = scope.get(k) {
                        match val {
                            JsonValue::String(s) if !s.trim().is_empty() => {
                                return Some(s.trim().to_owned());
                            }
                            JsonValue::Number(n) if n.is_finite() => {
                                return Some(format!("{n}"));
                            }
                            _ => {}
                        }
                    }
                }
            }
            None
        };

        Ok(Self {
            block_height: pick_u64(&["block_height", "height", "tip_height", "latest_block"]),
            epoch: pick_u64(&["epoch", "current_epoch", "latest_epoch"]),
            active_peers: pick_u64(&["active_peers", "connected_peers", "peers", "peer_count"]),
            validators_online: pick_u64(&[
                "validators_online",
                "active_validators",
                "active_miners",
                "committee_size",
                "validators",
            ]),
            circulating_xcr: pick_display(&[
                "circulating_xcr",
                "circulating_supply",
                "supply_xcr",
                "supply",
            ]),
            total_staked_xcr: pick_display(&["total_staked_xcr", "staked_xcr", "burned_xcr"]),
            tx_24h: pick_u64(&[
                "tx_24h",
                "transactions_24h",
                "finalized_tx_count",
                "payments",
                "tx_count",
            ]),
            work_credit_rate: pick_display(&[
                "work_credit_rate",
                "work_per_credit",
                "work_per_credit_micros_ema",
            ]),
            network_label: pick_display(&["network_label", "network", "chain_id"]),
            raw_updated_at: pick_display(&["updated_at", "generated_at", "timestamp"]),
        })
    }
}

fn str_field(obj: &JsonValue, key: &str) -> String {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_owned()
}

fn opt_str_field(obj: &JsonValue, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn arr_field<'a>(obj: &'a JsonValue, key: &str) -> &'a [JsonValue] {
    obj.get(key).and_then(JsonValue::as_array).unwrap_or(&[])
}

fn str_list_field(obj: &JsonValue, key: &str) -> Vec<String> {
    arr_field(obj, key)
        .iter()
        .filter_map(JsonValue::as_str)
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn parses_real_credits_status_summary_json() {
        let summary_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../../../../credits-websites/web/net/status/summary.json");
        let raw = std::fs::read_to_string(&summary_path).unwrap_or_else(|e| {
            panic!("failed reading {}: {e}", summary_path.display())
        });

        let feed = NetworkStatusFeed::parse_json(&raw).expect("parse real summary.json");
        assert_eq!(feed.schema_version, 1);
        assert!(!feed.generated_at.is_empty());
        assert_eq!(feed.overall_status.indicator, "minor");
        assert!(feed.overall_status.funds_safe);
        assert!(feed.banner.as_ref().is_some_and(|b| b.show));
        assert!(feed.components.len() >= 7);
        assert_eq!(feed.components[0].id, "consensus-sealing");
        assert!(feed.daily_history.len() >= 2);
        assert!(!feed.incidents.is_empty());
        assert!(!feed.incidents[0].updates.is_empty());
        assert!(feed.incidents[0].postmortem.is_some());
        assert!(feed.ongoing_work.len() >= 2);
        assert!(feed.protocol_changes.len() >= 2);
        assert!(feed.remediations.len() >= 5);
    }

    #[test]
    fn parses_partial_explorer_summary_gracefully() {
        let raw = r#"{
            "network": "mainnet",
            "epoch": 4821,
            "connected_peers": 64,
            "active_miners": 27,
            "supply_xcr": "12450890.50 XCR",
            "payments": 19244,
            "updated_at": "2027-01-02T15:00:00Z"
        }"#;
        let summary = ExplorerNetworkSummary::parse_json(raw).expect("parse explorer JSON");
        assert_eq!(summary.epoch, Some(4821));
        assert_eq!(summary.active_peers, Some(64));
        assert_eq!(summary.validators_online, Some(27));
        assert_eq!(summary.circulating_xcr.as_deref(), Some("12450890.50 XCR"));
        assert_eq!(summary.tx_24h, Some(19244));
        assert_eq!(summary.network_label.as_deref(), Some("mainnet"));
    }
}
