// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Credits

//! Standalone keyless CLI entrypoint for `xcr-explorer`.

use std::env;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{self, Command};

use xcr_consensus::NetworkProfile;
use xcr_explorer::{
    explorer_seeds_for_network, explorer_snapshot_json_for_network, serve_explorer_for_network,
};

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8080";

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
            b.is_ascii_alphanumeric()
                || matches!(b, b':' | b'/' | b'.' | b'-' | b'_' | b'[' | b']')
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
    let mut http_bind: Option<String> = None;
    let mut network = NetworkProfile::TestnetBeta;
    let mut custom_seeds: Vec<(String, SocketAddr)> = Vec::new();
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
                    Ok(parsed) => custom_seeds.extend(parsed),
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

    if custom_seeds.is_empty() {
        custom_seeds = explorer_seeds_for_network(network)
            .map(|(name, addr)| (name.to_owned(), addr.parse().unwrap()))
            .collect();
    }

    if let Some(path) = snapshot_path {
        let json = explorer_snapshot_json_for_network(&custom_seeds, network);
        if let Err(e) = std::fs::write(&path, json.as_bytes()) {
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
    let browser_url = browser_url_for(listener.local_addr().unwrap());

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
    if let Err(err) = serve_explorer_for_network(listener, custom_seeds, network) {
        eprintln!("explorer error: {err}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
