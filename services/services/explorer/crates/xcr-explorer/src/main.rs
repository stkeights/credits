// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Standalone keyless CLI entrypoint for `xcr-explorer`.

#![forbid(unsafe_code)]

use std::env;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{self, Command};
use std::time::{SystemTime, UNIX_EPOCH};

use xcr_consensus::{MAINNET_GENESIS_UNIX, NetworkProfile};
use xcr_explorer::{
    ExplorerSeed, explorer_discovered_peers_for_network,
    explorer_snapshot_json_with_peers_and_prev, serve_explorer_with_peers,
};

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8080";

/// Resolves the default network profile using the canonical [`MAINNET_GENESIS_UNIX`] cutover
/// (`Mainnet` once `now_unix >= MAINNET_GENESIS_UNIX`, `TestnetBeta` before), matching
/// `xcr-console` auto-cutover semantics when no explicit CLI network flag is passed.
fn default_network_for_unix(now_unix: u64) -> NetworkProfile {
    if now_unix >= MAINNET_GENESIS_UNIX {
        NetworkProfile::Mainnet
    } else {
        NetworkProfile::TestnetBeta
    }
}

fn browser_url_for(local: SocketAddr) -> String {
    let host = match local.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    format!("http://{}", SocketAddr::new(host, local.port()))
}

fn is_safe_browser_url(url: &str) -> bool {
    (url.starts_with("http://") || url.starts_with("https://"))
        && url.len() <= 256
        && url.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b':' | b'/' | b'.' | b'-' | b'_' | b'[' | b']')
        })
}

fn try_open_browser(url: &str) {
    if !is_safe_browser_url(url) {
        return;
    }
    if cfg!(target_os = "windows") {
        let _ = Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn();
    } else if cfg!(target_os = "macos") {
        let _ = Command::new("open").arg(url).spawn();
    } else {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

fn parse_seeds(spec: &str) -> Result<Vec<(String, SocketAddr)>, String> {
    let mut out = Vec::new();
    for entry in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (label, raw_addr) = entry.split_once('=').unwrap_or((entry, entry));
        let parsed: SocketAddr = raw_addr
            .parse()
            .map_err(|e| format!("invalid seed socket '{raw_addr}': {e}"))?;
        out.push((label.to_owned(), parsed));
    }
    Ok(out)
}

fn main() {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut http_bind: Option<String> = None;
    let mut network = default_network_for_unix(now_unix);
    let mut custom_seeds: Vec<ExplorerSeed> = Vec::new();
    let mut snapshot_path: Option<PathBuf> = None;
    let mut open_browser = false;

    let args: Vec<String> = env::args().skip(1).collect();
    if matches!(
        args.first().map(String::as_str),
        Some("--version" | "-V" | "version")
    ) {
        println!("xcr-explorer {}", xcr_primitives::FULL_VERSION);
        return;
    }

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--http" if i + 1 < args.len() => {
                http_bind = Some(args[i + 1].clone());
                i += 2;
            }
            "--testnet" => {
                network = NetworkProfile::TestnetBeta;
                i += 1;
            }
            "--mainnet" => {
                network = NetworkProfile::Mainnet;
                i += 1;
            }
            "--devnet" => {
                network = NetworkProfile::LocalDevnet;
                i += 1;
            }
            "--explorer" => {
                // Accepted as a no-op for CLI familiarity when migrating from `xcr-gateway --explorer`.
                i += 1;
            }
            "--open" => {
                open_browser = true;
                i += 1;
            }
            "--snapshot" if i + 1 < args.len() => {
                snapshot_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--seeds" if i + 1 < args.len() => {
                match parse_seeds(&args[i + 1]) {
                    Ok(parsed) => custom_seeds.extend(
                        parsed
                            .into_iter()
                            .map(|(label, addr)| ExplorerSeed::trusted(label, addr)),
                    ),
                    Err(e) => {
                        eprintln!("{e}");
                        process::exit(2);
                    }
                }
                i += 2;
            }
            other => {
                eprintln!(
                    "Usage: xcr-explorer [--http 127.0.0.1:8080] [--testnet | --mainnet | --devnet] [--seeds Name=IP:PORT,...] [--snapshot FILE] [--open] (got '{other}')"
                );
                process::exit(2);
            }
        }
    }

    let peers = if custom_seeds.is_empty() {
        // LAN/DHT-discovered peers stay `trusted_seed = false` so untrusted DHT peers can never
        // spoof explorer quorum or canonical root verification.
        explorer_discovered_peers_for_network(network)
    } else {
        custom_seeds
    };

    if let Some(path) = snapshot_path {
        let prev = std::fs::read_to_string(&path).ok();
        let json = explorer_snapshot_json_with_peers_and_prev(&peers, network, prev.as_deref());
        let tmp_path = path.with_extension("json.tmp");
        if let Err(e) = std::fs::write(&tmp_path, json.as_bytes())
            .and_then(|()| std::fs::rename(&tmp_path, &path))
        {
            let _ = std::fs::remove_file(&tmp_path);
            eprintln!("failed to write {}: {e}", path.display());
            process::exit(1);
        }
        println!("{json}");
        return;
    }

    let bind = http_bind.as_deref().unwrap_or(DEFAULT_BIND_ADDR);
    let listener = TcpListener::bind(bind).unwrap_or_else(|e| {
        eprintln!("failed to bind --http {bind}: {e}");
        process::exit(1);
    });
    let local_addr = listener.local_addr().unwrap_or_else(|e| {
        eprintln!("failed to read bound address for --http {bind}: {e}");
        process::exit(1);
    });
    let browser_url = browser_url_for(local_addr);

    println!("==========================================================================");
    println!(
        "  Credits (∀ / XCR) — Keyless Public Network Explorer ({})",
        network.chain_id()
    );
    println!("  Explorer Build : {}", xcr_primitives::FULL_VERSION);
    println!("  Listening on   : {browser_url}");
    println!("==========================================================================");
    if open_browser {
        try_open_browser(&browser_url);
    }
    if let Err(err) = serve_explorer_with_peers(listener, peers, network) {
        eprintln!("explorer error: {err}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_network_auto_cuts_over_at_mainnet_genesis_unix() {
        assert_eq!(
            default_network_for_unix(MAINNET_GENESIS_UNIX - 1),
            NetworkProfile::TestnetBeta
        );
        assert_eq!(
            default_network_for_unix(MAINNET_GENESIS_UNIX),
            NetworkProfile::Mainnet
        );
        assert_eq!(
            default_network_for_unix(MAINNET_GENESIS_UNIX + 3_600),
            NetworkProfile::Mainnet
        );
    }

    #[test]
    fn seed_specs_parse_named_and_bare_endpoints() {
        let parsed = parse_seeds("Sydney=127.0.0.1:9501, 127.0.0.1:9502").unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, "Sydney");
        assert_eq!(parsed[0].1, "127.0.0.1:9501".parse().unwrap());
        assert_eq!(parsed[1].0, "127.0.0.1:9502");
        assert!(parse_seeds("Bad=not_an_ip").is_err());
    }

    #[test]
    fn browser_url_maps_unspecified_bind_to_loopback_and_rejects_shell_chars() {
        assert_eq!(
            browser_url_for("0.0.0.0:8080".parse().unwrap()),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            browser_url_for("[::]:8080".parse().unwrap()),
            "http://[::1]:8080"
        );
        assert!(is_safe_browser_url("http://127.0.0.1:8080"));
        assert!(is_safe_browser_url("http://[::1]:8080"));
        assert!(!is_safe_browser_url("http://127.0.0.1:8080/&calc.exe"));
        assert!(!is_safe_browser_url("javascript:alert(1)"));
    }
}
