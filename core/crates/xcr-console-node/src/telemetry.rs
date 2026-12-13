// SPDX-License-Identifier: Apache-2.0
//! Background telemetry & sanitized `node.log` polling (`fetch_snapshot`) and rolling sparkline history.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Duration;

use xcr_console_sys::sanitize_terminal_text;
use xcr_p2p::{NodeRpcRequest, NodeRpcResponse, rpc_call};
use xcr_types::Address;

use crate::layout::Layout;
use crate::lifecycle::{self, NodeStatus};

const RPC_TIMEOUT: Duration = Duration::from_millis(700);
const MAX_HISTORY_SAMPLES: usize = 160;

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
    pub supply_bits: u64,
    pub burned_bits: u64,
    pub payments: u64,
    pub peers: u64,
    pub miners: u64,
}

/// Live wallet account balance snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Account {
    pub found: bool,
    pub bits: u64,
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
    pub session_start_bits: Option<u64>,
}

impl LiveSnapshot {
    pub fn empty(network_name: String) -> Self {
        let clean_net = sanitize_terminal_text(&network_name);
        let net_label = if clean_net.is_empty() {
            "testnet".to_owned()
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
            push_capped(&mut self.balance_history, (acc.bits as f64) / 1_000_000.0);
        }
    }

    pub fn earned_bits(&self, current_bits: u64) -> u64 {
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

fn cached_seeds(layout: &Layout, network_name: &str) -> Vec<SocketAddr> {
    static CACHE: Mutex<Option<(String, Vec<SocketAddr>)>> = Mutex::new(None);
    let mut guard = CACHE.lock().unwrap_or_else(|poison| poison.into_inner());
    if let Some((cached_name, list)) = guard.as_ref()
        && cached_name == network_name
    {
        return list.clone();
    }
    let list = lifecycle::seed_peers(layout.network_profile());
    *guard = Some((network_name.to_owned(), list.clone()));
    list
}

/// Queries local node status, network telemetry + wallet balance (local RPC first, then up to
/// 2 seed nodes with a 700ms timeout), and tails the last 8 sanitized lines of `node.log`.
pub fn fetch_snapshot(layout: &Layout, address: Option<&Address>) -> LiveData {
    let mut raw_status = lifecycle::status_at(layout);
    raw_status.network = sanitize_terminal_text(&raw_status.network);
    if raw_status.network.is_empty() {
        raw_status.network = "testnet".to_owned();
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

/// Reads at most the trailing 4096 bytes of `node.log` and returns the last `max_lines` non-empty
/// lines after stripping ANSI escapes and control/BiDi characters.
pub fn tail_log_lines(layout: &Layout, max_lines: usize) -> Vec<String> {
    if max_lines == 0 {
        return Vec::new();
    }
    let Ok(mut file) = File::open(layout.log_file()) else {
        return Vec::new();
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let _ = file.seek(SeekFrom::Start(len.saturating_sub(4096)));
    let mut buf = Vec::with_capacity(4096);
    if file.read_to_end(&mut buf).is_err() {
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
}
