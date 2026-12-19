// SPDX-License-Identifier: Apache-2.0
//! Background telemetry & sanitized `node.log` polling (`fetch_snapshot`) and rolling sparkline history.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use xcr_console_sys::sanitize_terminal_text;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_types::{Address, Amount, BITS_PER_CREDIT};

use crate::layout::Layout;
use crate::lifecycle::{self, NodeStatus};

const RPC_TIMEOUT: Duration = Duration::from_millis(700);
const MAX_HISTORY_SAMPLES: usize = 160;
const SEED_CACHE_EMPTY_TTL: Duration = Duration::from_secs(60);
const SEED_CACHE_POPULATED_TTL: Duration = Duration::from_secs(15 * 60);
const LOG_TAIL_SEEK_BYTES: u64 = 4096;
const LOG_TAIL_MAX_READ_BYTES: u64 = 8192;

/// Where live network figures came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    Local,
    Seed,
}

/// Live network-wide consensus telemetry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Net {
    pub epoch: u64,
    pub supply_bits: u128,
    pub burned_bits: u128,
    pub payments: u64,
    pub peers: u64,
    pub miners: u64,
}

impl Net {
    /// Circulating supply as a canonical 12-decimal protocol [`Amount`].
    pub const fn supply(self) -> Amount {
        Amount::from_bits(self.supply_bits)
    }

    /// Total burned supply as a canonical 12-decimal protocol [`Amount`].
    pub const fn burned(self) -> Amount {
        Amount::from_bits(self.burned_bits)
    }
}

/// Live wallet account balance snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Account {
    pub found: bool,
    pub bits: u128,
}

impl Account {
    /// Account balance as a canonical 12-decimal protocol [`Amount`].
    pub const fn balance(self) -> Amount {
        Amount::from_bits(self.bits)
    }
}

/// Formats raw `u128` bits (`10^-12 XCR`) with exact 12-decimal precision (`"{whole}.{frac:012} XCR"`).
pub fn format_bits_xcr(bits: u128) -> String {
    Amount::from_bits(bits).to_string()
}

/// Converts raw `u128` bits (`10^-12 XCR`) to floating-point XCR for sparkline plotting.
pub fn bits_to_credits_f64(bits: u128) -> f64 {
    (bits as f64) / (BITS_PER_CREDIT as f64)
}

/// Raw result of a single background telemetry & log poll (`fetch_snapshot`).
pub struct LiveData {
    pub network_name: String,
    pub node_status: NodeStatus,
    pub net: Option<Net>,
    pub via: Option<Via>,
    pub account: Option<Account>,
    pub log_lines: Vec<String>,
}

/// Accumulated live dashboard state shared lock-briefly between the background worker and UI loop.
pub struct LiveSnapshot {
    pub network_name: String,
    pub node_status: NodeStatus,
    pub net: Option<Net>,
    pub via: Option<Via>,
    pub account: Option<Account>,
    pub log_lines: Vec<String>,
    pub balance_history: Vec<f64>,
    pub peer_history: Vec<f64>,
    pub readings: usize,
    pub session_start_bits: Option<u128>,
}

impl LiveSnapshot {
    pub fn empty(network_name: String) -> Self {
        let clean_net = sanitize_terminal_text(&network_name);
        let net_label = if clean_net.is_empty() {
            Layout::default_network_name_now().to_owned()
        } else {
            clean_net
        };
        Self {
            node_status: NodeStatus {
                running: false,
                pid: None,
                network: net_label.clone(),
                reward_line: "Rewards go to the node's own wallet.".to_owned(),
                rpc: None,
            },
            network_name: net_label,
            net: None,
            via: None,
            account: None,
            log_lines: Vec::new(),
            balance_history: Vec::new(),
            peer_history: Vec::new(),
            readings: 0,
            session_start_bits: None,
        }
    }

    pub fn clone_snapshot(&self) -> Self {
        Self {
            network_name: self.network_name.clone(),
            node_status: NodeStatus {
                running: self.node_status.running,
                pid: self.node_status.pid,
                network: self.node_status.network.clone(),
                reward_line: self.node_status.reward_line.clone(),
                rpc: self.node_status.rpc,
            },
            net: self.net,
            via: self.via,
            account: self.account,
            log_lines: self.log_lines.clone(),
            balance_history: self.balance_history.clone(),
            peer_history: self.peer_history.clone(),
            readings: self.readings,
            session_start_bits: self.session_start_bits,
        }
    }

    pub fn reset_wallet_tracking(&mut self) {
        self.account = None;
        self.balance_history.clear();
        self.session_start_bits = None;
    }

    pub fn apply(&mut self, data: LiveData) {
        self.readings = self.readings.saturating_add(1);
        self.network_name = data.network_name;
        self.node_status = data.node_status;
        self.net = data.net;
        self.via = data.via;
        self.account = data.account;
        self.log_lines = data.log_lines;

        let peer_sample = match data.net {
            Some(n) => n.peers as f64,
            None => 0.0,
        };
        push_capped(&mut self.peer_history, peer_sample);

        if let Some(acc) = data.account {
            let _ = self.session_start_bits.get_or_insert(acc.bits);
            push_capped(&mut self.balance_history, bits_to_credits_f64(acc.bits));
        }
    }

    pub fn earned_bits(&self, current_bits: u128) -> u128 {
        match self.session_start_bits {
            Some(start) => current_bits.saturating_sub(start),
            None => 0,
        }
    }
}

fn push_capped(buf: &mut Vec<f64>, val: f64) {
    if buf.len() >= MAX_HISTORY_SAMPLES {
        buf.remove(0);
    }
    buf.push(val);
}

struct SeedCacheEntry {
    network_name: String,
    seeds: Vec<SocketAddr>,
    fetched_at: Instant,
}

impl SeedCacheEntry {
    fn is_fresh(&self, network_name: &str, now: Instant) -> bool {
        if self.network_name != network_name {
            return false;
        }
        let ttl = if self.seeds.is_empty() {
            SEED_CACHE_EMPTY_TTL
        } else {
            SEED_CACHE_POPULATED_TTL
        };
        now.saturating_duration_since(self.fetched_at) < ttl
    }
}

fn cached_seeds_with(
    cache: &Mutex<Option<SeedCacheEntry>>,
    network_name: &str,
    now: Instant,
    resolve: impl FnOnce() -> Vec<SocketAddr>,
) -> Vec<SocketAddr> {
    {
        let guard = cache.lock().unwrap_or_else(|poison| poison.into_inner());
        if let Some(entry) = guard.as_ref()
            && entry.is_fresh(network_name, now)
        {
            return entry.seeds.clone();
        }
    }
    let list = resolve();
    let mut guard = cache.lock().unwrap_or_else(|poison| poison.into_inner());
    *guard = Some(SeedCacheEntry {
        network_name: network_name.to_owned(),
        seeds: list.clone(),
        fetched_at: now,
    });
    list
}

fn cached_seeds(layout: &Layout, network_name: &str) -> Vec<SocketAddr> {
    static CACHE: Mutex<Option<SeedCacheEntry>> = Mutex::new(None);
    cached_seeds_with(&CACHE, network_name, Instant::now(), || {
        lifecycle::seed_peers(layout.network_profile())
    })
}

/// Queries local node status, network telemetry + wallet balance (local RPC first, then up to
/// 2 seed nodes with a 700ms timeout), and tails the last 8 sanitized lines of `node.log`.
pub fn fetch_snapshot(layout: &Layout, address: Option<&Address>) -> LiveData {
    let mut raw_status = lifecycle::status_at(layout);
    raw_status.network = sanitize_terminal_text(&raw_status.network);
    if raw_status.network.is_empty() {
        raw_status.network = Layout::default_network_name_now().to_owned();
    }
    raw_status.reward_line = sanitize_terminal_text(&raw_status.reward_line);
    let network_name = raw_status.network.clone();

    let mut targets: Vec<(SocketAddr, Via)> = Vec::with_capacity(3);
    if let Ok(local) = lifecycle::local_rpc(layout) {
        targets.push((local, Via::Local));
    }
    for seed in cached_seeds(layout, &network_name).into_iter().take(2) {
        targets.push((seed, Via::Seed));
    }

    let mut net = None;
    let mut via = None;
    let mut account = None;

    for (addr, source) in targets {
        let Ok(NodeRpcResponse::NetworkTelemetry {
            epoch,
            circulating_supply,
            total_burned,
            finalized_tx_count,
            connected_peers,
            active_miners,
            ..
        }) = rpc_call(addr, &NodeRpcRequest::GetNetworkTelemetry, RPC_TIMEOUT)
        else {
            continue;
        };

        net = Some(Net {
            epoch: epoch.0,
            supply_bits: circulating_supply.bits(),
            burned_bits: total_burned.bits(),
            payments: finalized_tx_count,
            peers: u64::from(connected_peers),
            miners: u64::from(active_miners),
        });
        via = Some(source);
        // Privacy boundary: NEVER transmit the user's wallet `Address` over unencrypted UDP
        // to remote public seed nodes; query `GetAccount` strictly against the local node.
        account = if source == Via::Local {
            address.and_then(|target_addr| {
                match rpc_call(
                    addr,
                    &NodeRpcRequest::GetAccount {
                        address: xcr_node::NodeAddress::from_bytes(*target_addr.as_bytes()),
                    },
                    RPC_TIMEOUT,
                ) {
                    Ok(NodeRpcResponse::AccountInfo { found, balance, .. }) => Some(Account {
                        found,
                        bits: if found { balance.bits() } else { 0 },
                    }),
                    _ => None,
                }
            })
        } else {
            None
        };
        break;
    }

    let log_lines = tail_log_lines(layout, 8);

    LiveData {
        network_name,
        node_status: raw_status,
        net,
        via,
        account,
        log_lines,
    }
}

fn tail_log_from_reader<R: Read + Seek>(
    mut reader: R,
    file_len: u64,
    max_lines: usize,
) -> Vec<String> {
    if max_lines == 0 {
        return Vec::new();
    }
    let _ = reader.seek(SeekFrom::Start(
        file_len.saturating_sub(LOG_TAIL_SEEK_BYTES),
    ));
    let mut buf = Vec::with_capacity(LOG_TAIL_SEEK_BYTES as usize);
    if reader
        .take(LOG_TAIL_MAX_READ_BYTES)
        .read_to_end(&mut buf)
        .is_err()
    {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let cleaned: Vec<String> = text
        .lines()
        .map(sanitize_terminal_text)
        .filter(|l| !l.is_empty())
        .collect();
    let keep_from = cleaned.len().saturating_sub(max_lines);
    cleaned[keep_from..].to_vec()
}

/// Reads at most the trailing 8 KiB (seeking to EOF − 4 KiB first) of `node.log` and returns
/// the last `max_lines` non-empty lines after stripping ANSI escapes and control/BiDi characters.
pub fn tail_log_lines(layout: &Layout, max_lines: usize) -> Vec<String> {
    if max_lines == 0 {
        return Vec::new();
    }
    let Ok(file) = File::open(layout.log_file()) else {
        return Vec::new();
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    tail_log_from_reader(file, len, max_lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::TempLayout;

    #[test]
    fn log_tail_sanitizes_ansi_escapes_from_log_files() {
        let tmp = TempLayout::new("dash-log-sanitize");
        let _ = std::fs::create_dir_all(&tmp.layout.root);
        std::fs::write(
            tmp.layout.log_file(),
            "clean line 1\n\x1b[31mred-injected\x1b[0m line 2\n",
        )
        .expect("write log");
        let lines = tail_log_lines(&tmp.layout, 8);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "clean line 1");
        assert_eq!(lines[1], "red-injected line 2");
    }

    #[test]
    fn u128_above_u64_max_formats_with_12_decimals_and_tracks_balance_history() {
        // 25,000,000.123456789012 XCR > u64::MAX (~18,446,744.073709551615 XCR)
        let big_bits: u128 = 25_000_000u128 * BITS_PER_CREDIT + 123_456_789_012u128;
        assert!(big_bits > u128::from(u64::MAX));
        assert_eq!(format_bits_xcr(big_bits), "25000000.123456789012 XCR");

        let above_u64 = u128::from(u64::MAX) + 1;
        assert_eq!(format_bits_xcr(above_u64), "18446744.073709551616 XCR");

        let net = Net {
            epoch: 42,
            supply_bits: big_bits,
            burned_bits: u128::from(u64::MAX) + 500,
            payments: 100,
            peers: 8,
            miners: 4,
        };
        assert_eq!(net.supply().to_string(), "25000000.123456789012 XCR");
        assert_eq!(net.burned().to_string(), "18446744.073709552115 XCR");

        let acc = Account {
            found: true,
            bits: big_bits,
        };
        assert_eq!(acc.balance().to_string(), "25000000.123456789012 XCR");

        let mut snap = LiveSnapshot::empty("mainnet".to_owned());
        let data1 = LiveData {
            network_name: "mainnet".to_owned(),
            node_status: snap.node_status.clone(),
            net: Some(net),
            via: Some(Via::Local),
            account: Some(acc),
            log_lines: Vec::new(),
        };
        snap.apply(data1);
        assert_eq!(snap.session_start_bits, Some(big_bits));
        assert_eq!(
            snap.earned_bits(big_bits + BITS_PER_CREDIT),
            BITS_PER_CREDIT
        );
        assert_eq!(snap.balance_history.len(), 1);
        assert!(
            (snap.balance_history[0] - 25_000_000.123_456_789).abs() < 1e-4,
            "sparkline value must divide by 10^12 (BITS_PER_CREDIT), got {}",
            snap.balance_history[0]
        );
    }

    #[test]
    fn seed_cache_uses_60s_ttl_when_empty_and_15m_ttl_when_populated() {
        let cache: Mutex<Option<SeedCacheEntry>> = Mutex::new(None);
        let t0 = Instant::now();
        let mut calls = 0usize;

        // Offline startup returns empty seed list:
        let first = cached_seeds_with(&cache, "mainnet", t0, || {
            calls += 1;
            Vec::new()
        });
        assert!(first.is_empty());
        assert_eq!(calls, 1);

        // Within 60s empty TTL, stays cached without hammering DNS:
        let still_empty =
            cached_seeds_with(&cache, "mainnet", t0 + Duration::from_secs(59), || {
                calls += 1;
                vec!["127.0.0.1:9501".parse().unwrap()]
            });
        assert!(still_empty.is_empty());
        assert_eq!(calls, 1);

        // At 60s, empty cache expires and automatically recovers once network returns:
        let seed_a: SocketAddr = "127.0.0.1:9501".parse().unwrap();
        let recovered = cached_seeds_with(&cache, "mainnet", t0 + Duration::from_secs(60), || {
            calls += 1;
            vec![seed_a]
        });
        assert_eq!(recovered, vec![seed_a]);
        assert_eq!(calls, 2);

        // Populated cache stays fresh for 15 minutes (14m59s still cached):
        let cached_pop = cached_seeds_with(
            &cache,
            "mainnet",
            t0 + Duration::from_secs(60 + 14 * 60 + 59),
            || {
                calls += 1;
                vec!["127.0.0.1:9502".parse().unwrap()]
            },
        );
        assert_eq!(cached_pop, vec![seed_a]);
        assert_eq!(calls, 2);

        // At 15 minutes after population, cache refreshes:
        let seed_b: SocketAddr = "127.0.0.1:9502".parse().unwrap();
        let refreshed = cached_seeds_with(
            &cache,
            "mainnet",
            t0 + Duration::from_secs(60 + 15 * 60),
            || {
                calls += 1;
                vec![seed_b]
            },
        );
        assert_eq!(refreshed, vec![seed_b]);
        assert_eq!(calls, 3);

        // Switching networks invalidates immediately:
        let other_net = cached_seeds_with(
            &cache,
            "testnet",
            t0 + Duration::from_secs(60 + 15 * 60 + 1),
            || {
                calls += 1;
                vec![seed_a]
            },
        );
        assert_eq!(other_net, vec![seed_a]);
        assert_eq!(calls, 4);
    }

    #[test]
    fn tail_log_lines_is_strictly_bounded_on_large_and_growing_logs() {
        // 1) File on disk much larger than 4 KiB / 8 KiB:
        let tmp = TempLayout::new("tail-bounded");
        let _ = std::fs::create_dir_all(&tmp.layout.root);
        let mut big = String::with_capacity(64 * 1024);
        for i in 0..2_000 {
            use std::fmt::Write as _;
            let _ = writeln!(big, "log entry number {i:04} with padding payload bytes");
        }
        std::fs::write(tmp.layout.log_file(), &big).expect("write big log");
        let tail = tail_log_lines(&tmp.layout, 5);
        assert_eq!(tail.len(), 5);
        assert!(tail[0].contains("1995"), "got {:?}", tail);
        assert!(tail[4].contains("1999"), "got {:?}", tail);

        // 2) Simulated live-growing reader where more than 8 KiB arrives after initial stat:
        struct GrowingReader {
            pos: u64,
            bytes_read: usize,
            total_available: usize,
        }
        impl Read for GrowingReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let rem = self.total_available.saturating_sub(self.bytes_read);
                if rem == 0 {
                    return Ok(0);
                }
                let n = buf.len().min(rem);
                for (idx, slot) in buf[..n].iter_mut().enumerate() {
                    *slot = if (self.bytes_read + idx) % 32 == 31 {
                        b'\n'
                    } else {
                        b'x'
                    };
                }
                self.bytes_read += n;
                Ok(n)
            }
        }
        impl Seek for GrowingReader {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                match pos {
                    SeekFrom::Start(p) => self.pos = p,
                    SeekFrom::Current(d) => self.pos = self.pos.saturating_add_signed(d),
                    SeekFrom::End(_) => {}
                }
                Ok(self.pos)
            }
        }

        let mut reader = GrowingReader {
            pos: 0,
            bytes_read: 0,
            total_available: 10 * 1024 * 1024, // 10 MiB concurrently appended!
        };
        let lines = tail_log_from_reader(&mut reader, 4096, 8);
        assert_eq!(lines.len(), 8);
        assert!(
            reader.bytes_read <= LOG_TAIL_MAX_READ_BYTES as usize,
            "tail_log_from_reader read {} bytes (> {} cap)",
            reader.bytes_read,
            LOG_TAIL_MAX_READ_BYTES
        );
    }
}
