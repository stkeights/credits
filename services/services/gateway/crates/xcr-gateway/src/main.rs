// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Headless CLI entrypoint for `xcr-gateway`: Merchant POS checkout, signed webhooks, `HTTP 402`
//! challenges, metered payment-channel streams, `MCP` AI-agent allowances, and keyless transaction
//! relay (`--relay`).

#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::undocumented_unsafe_blocks)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

mod signal;

use std::env;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process;

use xcr_gateway::headless_gateway::{LiveGatewayOptions, serve_live_wallet_gateway_with_shutdown};
use xcr_gateway::operator::{OperatorToken, agent_token_path_for_wallet, token_path_for_wallet};
use xcr_gateway::{
    DEFAULT_PROXY_MOUNT_PREFIX, DEFAULT_PROXY_PRICE_BITS, GatewayListeners, PaidProxyConfig,
    UpstreamTarget, log_event, metrics_env_enabled,
};

const DEFAULT_LOCAL_NODE_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9500);

fn secret_flag_refused(flag: &str) -> String {
    let instead = if flag == "--password" {
        "--password-file FILE (a file only you can read) or --password-stdin (one line on standard input)"
    } else {
        "--webhook-secret-file FILE (a file only you can read) or the XCR_WEBHOOK_SECRET environment variable"
    };
    format!(
        "{flag} is not accepted: a secret on the command line can be read by every user of this computer in the process list. Use {instead}."
    )
}

fn read_secret_file(flag: &str, path: &str) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("{flag} {path}: {e}");
        process::exit(2);
    });
    let secret = strip_line_break(&text).to_owned();
    if secret.is_empty() {
        eprintln!("{flag} {path}: the file is empty");
        process::exit(2);
    }
    secret
}

fn read_secret_line_from_stdin() -> String {
    let mut line = String::new();
    if let Err(e) = std::io::stdin().read_line(&mut line) {
        eprintln!("--password-stdin: {e}");
        process::exit(2);
    }
    let secret = strip_line_break(&line).to_owned();
    if secret.is_empty() {
        eprintln!("--password-stdin: standard input is empty");
        process::exit(2);
    }
    secret
}

fn strip_line_break(text: &str) -> &str {
    let t = text.strip_suffix('\n').unwrap_or(text);
    t.strip_suffix('\r').unwrap_or(t)
}

const DEFAULT_PUBLIC_ADDR: &str = "127.0.0.1:8080";

fn bind_or_exit(flag: &str, addr: &str) -> TcpListener {
    TcpListener::bind(addr).unwrap_or_else(|e| {
        eprintln!("failed to bind {flag} {addr}: {e}");
        process::exit(1);
    })
}

fn admin_bind_problem(addr: &str) -> Option<String> {
    match addr.parse::<SocketAddr>() {
        Err(_) => Some(format!(
            "--admin-http / --wallet-http needs a loopback IP address and port on this computer, for example 127.0.0.1:8081 (got '{addr}')."
        )),
        Ok(a) if !a.ip().is_loopback() => Some(format!(
            "{addr}: the operator administration listener is only served on loopback (127.0.0.1 or [::1]). \
             Tunnel to it over SSH (`ssh -L 8081:127.0.0.1:8081 HOST`) from another machine. \
             Customers reach the checkout and 402 APIs on --http."
        )),
        Ok(_) => None,
    }
}

fn bind_gateway_listeners(public: Option<&str>, admin: Option<&str>) -> GatewayListeners {
    let Some(admin) = admin else {
        return GatewayListeners::public_only(bind_or_exit(
            "--http",
            public.unwrap_or(DEFAULT_PUBLIC_ADDR),
        ));
    };
    if let Some(problem) = admin_bind_problem(admin) {
        eprintln!("{problem}");
        process::exit(2);
    }
    let admin = bind_or_exit("--admin-http", admin);
    match public {
        Some(public) => GatewayListeners::both(bind_or_exit("--http", public), admin),
        None => GatewayListeners::wallet_only(admin),
    }
}

fn print_listeners(
    listeners: &GatewayListeners,
    token_path: &std::path::Path,
) -> Option<OperatorToken> {
    let token = listeners.wallet_addr().map(|a| {
        let tok = OperatorToken::issue(token_path).unwrap_or_else(|e| {
            eprintln!(
                "failed to write the operator token to {}: {e}",
                token_path.display()
            );
            process::exit(1);
        });
        println!(
            "  Operator API   : http://{a}  (loopback only; send Authorization: Bearer <token in {}>)",
            token_path.display()
        );
        tok
    });
    if token.is_none() {
        println!(
            "  Operator API   : off  (add --admin-http 127.0.0.1:PORT for /rpc, /mcp, /api/receipts, /api/refund)"
        );
    }
    match listeners.public_addr() {
        Some(a) => {
            println!("  Public checkout: http://{a}  (shop, HTTP 402, stream & relay endpoints)")
        }
        None => println!("  Public checkout: off  (add --http ADDR to serve customers)"),
    }
    token
}

fn usage_text() -> &'static str {
    "Usage: xcr-gateway [--http 127.0.0.1:8080] [--admin-http 127.0.0.1:8081] \
[--testnet | --devnet | --mainnet] [--node IP:PORT] [--wallet PATH] \
[--password-file FILE | --password-stdin] [--webhook https://HOST/PATH] \
[--webhook-secret-file FILE] \
[--proxy-upstream http://127.0.0.1:8000[/BASE]] [--price-bits BITS] \
[--proxy-prefix /PREFIX] [--proxy-route /PATH=BITS]... [--402-price /RESOURCE=BITS]... \
[--stream NAME,unit=byte|line|sse-event,price_pico=N,interval=N,credit=N,max_units=N,upstream=http://HOST:PORT/PATH]... \
[--relay] [--data-dir PATH] [--metrics]\n\
\n\
Paid HTTP-402 Reverse Proxy Options:\n\
  --proxy-upstream URL   Turnkey HTTP/1.1 upstream API to monetize (e.g. http://127.0.0.1:8000)\n\
  --price-bits BITS      Default per-request price in bits (default: 100000000 = 0.0001 XCR)\n\
  --proxy-prefix PREFIX  Public mount prefix (default: /proxy, or /v1 for AI inference servers)\n\
  --proxy-route P=BITS   Repeatable per-endpoint pricing override (e.g. /v1/chat=500)\n\
  --402-price R=BITS     Repeatable minimum HTTP-402 resource price (e.g. /api/v1/pro=5000)\n\
\n\
Observability Options:\n\
  --metrics              Expose Prometheus metrics on public --http /metrics (also XCR_GATEWAY_METRICS=1)\n\
  XCR_LOG_FORMAT=json    Emit structured single-line JSON events to stderr"
}

fn build_paid_proxy_config(
    upstream_url: Option<&str>,
    price_bits: Option<u128>,
    prefix: Option<&str>,
    routes: Vec<(String, xcr_primitives::Amount)>,
) -> Result<Option<PaidProxyConfig>, String> {
    let Some(raw_url) = upstream_url else {
        if price_bits.is_some() || prefix.is_some() || !routes.is_empty() {
            return Err(
                "--price-bits, --proxy-prefix, and --proxy-route require --proxy-upstream http://HOST:PORT[/BASE]"
                    .into(),
            );
        }
        return Ok(None);
    };
    let bits = price_bits.unwrap_or(DEFAULT_PROXY_PRICE_BITS);
    if bits == 0 {
        return Err("--price-bits must be at least 1".into());
    }
    let upstream = UpstreamTarget::parse(raw_url)
        .map_err(|e| format!("invalid --proxy-upstream '{raw_url}': {e}"))?;
    let mut cfg = PaidProxyConfig::new(upstream, xcr_primitives::Amount::from_bits(bits))
        .with_mount_prefix(prefix.unwrap_or(DEFAULT_PROXY_MOUNT_PREFIX));
    cfg.route_prices = routes;
    cfg.validate()
        .map_err(|e| format!("invalid paid reverse proxy configuration: {e}"))?;
    Ok(Some(cfg))
}

fn main() {
    let mut public_bind: Option<String> = None;
    let mut admin_bind: Option<String> = None;
    let mut data_dir = PathBuf::from("./gateway-data");
    let mut relay_mode = false;
    let mut live_node_addr: Option<SocketAddr> = None;
    let mut wallet_mode = false;
    let mut wallet_path: Option<PathBuf> = None;
    let mut password_opt: Option<String> = None;
    let mut webhook_url: Option<String> = None;
    let mut webhook_secret: Option<String> = env::var("XCR_WEBHOOK_SECRET")
        .ok()
        .filter(|s| !s.is_empty());
    let mut network_label = String::from("Live P2P Mesh");
    let mut network = xcr_consensus::NetworkProfile::Mainnet;
    let mut explicit_network: Option<xcr_consensus::NetworkProfile> = None;
    let mut stream_resources = Vec::new();
    let mut proxy_upstream: Option<String> = None;
    let mut proxy_price_bits: Option<u128> = None;
    let mut proxy_prefix: Option<String> = None;
    let mut proxy_routes: Vec<(String, xcr_primitives::Amount)> = Vec::new();
    let mut http402_prices: Vec<(String, xcr_primitives::Amount)> = Vec::new();
    let mut enable_public_metrics = metrics_env_enabled();

    let args: Vec<String> = env::args().skip(1).collect();
    if matches!(
        args.first().map(String::as_str),
        Some("--version" | "-V" | "version")
    ) {
        println!("xcr-gateway {}", xcr_primitives::FULL_VERSION);
        return;
    }
    if args.iter().any(|a| matches!(a.as_str(), "--help" | "-h")) {
        println!("{}", usage_text());
        return;
    }

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--http" if i + 1 < args.len() => {
                public_bind = Some(args[i + 1].clone());
                i += 2;
            }
            "--admin-http" | "--wallet-http" if i + 1 < args.len() => {
                admin_bind = Some(args[i + 1].clone());
                i += 2;
            }
            "--data-dir" if i + 1 < args.len() => {
                data_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--testnet" => {
                wallet_mode = true;
                network_label = String::from("Global Public Testnet");
                network = xcr_consensus::NetworkProfile::TestnetBeta;
                explicit_network = Some(xcr_consensus::NetworkProfile::TestnetBeta);
                i += 1;
            }
            "--devnet" => {
                wallet_mode = true;
                network = xcr_consensus::NetworkProfile::LocalDevnet;
                explicit_network = Some(xcr_consensus::NetworkProfile::LocalDevnet);
                network_label = String::from("Local devnet");
                i += 1;
            }
            "--mainnet" => {
                wallet_mode = true;
                network = xcr_consensus::NetworkProfile::Mainnet;
                explicit_network = Some(xcr_consensus::NetworkProfile::Mainnet);
                network_label = String::from("Mainnet");
                i += 1;
            }
            "--node" if i + 1 < args.len() => {
                let parsed: SocketAddr = args[i + 1].parse().unwrap_or_else(|e| {
                    eprintln!("invalid --node socket '{}': {e}", args[i + 1]);
                    process::exit(2);
                });
                live_node_addr = Some(parsed);
                i += 2;
            }
            "--wallet" if i + 1 < args.len() => {
                wallet_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--password" | "--webhook-secret" => {
                eprintln!("{}", secret_flag_refused(&args[i]));
                process::exit(2);
            }
            "--password-file" if i + 1 < args.len() => {
                password_opt = Some(read_secret_file("--password-file", &args[i + 1]));
                i += 2;
            }
            "--password-stdin" => {
                password_opt = Some(read_secret_line_from_stdin());
                i += 1;
            }
            "--webhook" if i + 1 < args.len() => {
                webhook_url = Some(args[i + 1].clone());
                i += 2;
            }
            "--webhook-secret-file" if i + 1 < args.len() => {
                webhook_secret = Some(read_secret_file("--webhook-secret-file", &args[i + 1]));
                i += 2;
            }
            "--stream" if i + 1 < args.len() => {
                match xcr_gateway::agent_stream::StreamResource::parse_spec(&args[i + 1]) {
                    Ok(res) => stream_resources.push(res),
                    Err(e) => {
                        eprintln!(
                            "invalid --stream '{}': {e}\nExample: --stream v1/chat,unit=sse-event,price_pico=250000,interval=20,credit=40,max_units=100000,upstream=http://127.0.0.1:9000/v1/chat",
                            args[i + 1]
                        );
                        process::exit(2);
                    }
                }
                i += 2;
            }
            "--proxy-upstream" if i + 1 < args.len() => {
                proxy_upstream = Some(args[i + 1].clone());
                i += 2;
            }
            "--price-bits" if i + 1 < args.len() => {
                let parsed: u128 = args[i + 1].parse().unwrap_or_else(|e| {
                    eprintln!("invalid --price-bits '{}': {e}", args[i + 1]);
                    process::exit(2);
                });
                if parsed == 0 {
                    eprintln!("--price-bits must be at least 1");
                    process::exit(2);
                }
                proxy_price_bits = Some(parsed);
                i += 2;
            }
            "--proxy-prefix" if i + 1 < args.len() => {
                proxy_prefix = Some(args[i + 1].clone());
                i += 2;
            }
            "--proxy-route" if i + 1 < args.len() => {
                match PaidProxyConfig::parse_route_price(&args[i + 1]) {
                    Ok(entry) => proxy_routes.push(entry),
                    Err(e) => {
                        eprintln!(
                            "invalid --proxy-route '{}': {e}\nExample: --proxy-route /v1/chat=500",
                            args[i + 1]
                        );
                        process::exit(2);
                    }
                }
                i += 2;
            }
            "--402-price" if i + 1 < args.len() => {
                match PaidProxyConfig::parse_route_price(&args[i + 1]) {
                    Ok(entry) => http402_prices.push(entry),
                    Err(e) => {
                        eprintln!(
                            "invalid --402-price '{}': {e}\nExample: --402-price /api/v1/pro=5000",
                            args[i + 1]
                        );
                        process::exit(2);
                    }
                }
                i += 2;
            }
            "--relay" => {
                relay_mode = true;
                i += 1;
            }
            "--metrics" => {
                enable_public_metrics = true;
                i += 1;
            }
            "--explorer" | "--seeds" | "--snapshot" => {
                eprintln!(
                    "{} moved to the keyless standalone `xcr-explorer` binary (`stkeights/credits`, under `services/services/explorer`).",
                    args[i]
                );
                process::exit(2);
            }
            "--open" => {
                eprintln!(
                    "`xcr-gateway` is headless (no browser wallet HTML). Use `xcr-web-wallet --open` (`stkeights/credits`, under `apps/apps/web-wallet`) for the loopback browser wallet UI."
                );
                process::exit(2);
            }
            other => {
                eprintln!("{}\n(got '{other}')", usage_text());
                process::exit(2);
            }
        }
    }

    let paid_proxy = match build_paid_proxy_config(
        proxy_upstream.as_deref(),
        proxy_price_bits,
        proxy_prefix.as_deref(),
        proxy_routes,
    ) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("{e}");
            process::exit(2);
        }
    };

    const MAKE_ONE: &str = "Use a long random value that your server also knows, for example the output of `openssl rand -hex 32`, and keep it private.";
    if let Some(url) = &webhook_url
        && let Err(e) = xcr_gateway::webhook::check_webhook_url(url)
    {
        eprintln!("--webhook {url}: {e}");
        process::exit(2);
    }
    let webhook_secret = match (&webhook_url, webhook_secret) {
        (None, None) => String::new(),
        (Some(_), None) => {
            eprintln!(
                "--webhook needs a secret to sign notifications with. Set --webhook-secret-file FILE or XCR_WEBHOOK_SECRET. {MAKE_ONE}"
            );
            process::exit(2);
        }
        (_, Some(s)) => {
            if let Err(e) = xcr_gateway::webhook::check_webhook_secret(&s) {
                eprintln!("webhook secret: {e}. {MAKE_ONE}");
                process::exit(2);
            }
            s
        }
    };

    let shutdown = match signal::install() {
        Ok(sig) => sig,
        Err(err) => {
            log_event(
                "warn",
                "signal.install_failed",
                &[("error", &err.to_string())],
            );
            xcr_gateway::ShutdownSignal::new()
        }
    };

    if relay_mode {
        if admin_bind.is_some() {
            eprintln!(
                "--admin-http / --wallet-http does not go with --relay: the relay holds no wallet. Use --http."
            );
            process::exit(2);
        }
        if paid_proxy.is_some() {
            eprintln!(
                "--proxy-upstream does not go with --relay: the keyless relay holds no wallet to issue HTTP 402 challenges."
            );
            process::exit(2);
        }
        let public_network = explicit_network.unwrap_or(xcr_consensus::NetworkProfile::TestnetBeta);
        let listener = bind_or_exit(
            "--http",
            public_bind.as_deref().unwrap_or(DEFAULT_PUBLIC_ADDR),
        );
        let local_addr = listener.local_addr().unwrap_or_else(|e| {
            eprintln!("failed to query local address of --http listener: {e}");
            process::exit(1);
        });
        let browser_url = format!("http://{local_addr}");
        let target_node = live_node_addr.unwrap_or_else(|| {
            xcr_p2p::resolve_network_bootstrap_peers(
                public_network,
                std::time::Duration::from_millis(1_500),
            )
            .into_iter()
            .next()
            .unwrap_or(DEFAULT_LOCAL_NODE_ADDR)
        });
        println!("==========================================================================");
        println!(
            "  Credits (∀ / XCR) — Keyless Payment Broadcaster ({})",
            public_network.chain_id()
        );
        println!("  Passes signed payments on to : {target_node}");
        println!("  POST {browser_url}/api/relay  (codes, parts or an SMS gateway's form)");
        println!("  GET  {browser_url}/healthz    (liveness check)");
        println!("==========================================================================");
        if let Err(err) = xcr_gateway::relay::serve_relay_with_shutdown(
            listener,
            target_node,
            &data_dir,
            public_network,
            enable_public_metrics,
            shutdown,
        ) {
            eprintln!("relay error: {err}");
            process::exit(1);
        }
        if let Some(sig) = signal::signal_name() {
            log_event(
                "info",
                "signal.handled",
                &[("signal", sig), ("mode", "relay")],
            );
        }
        return;
    }

    if !(wallet_mode || live_node_addr.is_some() || wallet_path.is_some()) {
        eprintln!(
            "Specify a headless gateway mode: `--mainnet`, `--testnet`, `--devnet`, `--node IP:PORT`, `--wallet PATH`, or `--relay`.\n\
             (For the standalone practice-chain browser wallet UI, run `xcr-web-wallet`; for the network explorer, run `xcr-explorer`.)"
        );
        process::exit(2);
    }

    let w_path = wallet_path.unwrap_or_else(|| PathBuf::from("./credit.wallet"));
    xcr_wallet::set_cli_network(network);
    let target_node = live_node_addr.unwrap_or_else(|| match network {
        xcr_consensus::NetworkProfile::LocalDevnet => DEFAULT_LOCAL_NODE_ADDR,
        _ => xcr_wallet::cli_wallet_node(&w_path),
    });

    println!("==========================================================================");
    println!("  Credits (∀ / XCR) — Headless Merchant POS, HTTP 402 & MCP Gateway");
    println!("  Connected Node : {target_node} ({network_label})");
    println!("  Wallet Seed    : {}", w_path.display());
    let listeners = bind_gateway_listeners(public_bind.as_deref(), admin_bind.as_deref());
    let operator_token = print_listeners(&listeners, &token_path_for_wallet(&w_path, network));
    if operator_token.is_some() {
        println!(
            "  AI agents (MCP): POST /mcp with Authorization: Bearer <token in {}>",
            agent_token_path_for_wallet(&w_path, network).display()
        );
    }
    println!("==========================================================================");
    for res in &stream_resources {
        println!(
            "  Metered stream : {} ({} pico-XCR per {}, voucher every {}, credit {})",
            res.name,
            res.terms.price_pico_per_unit,
            res.terms.unit.as_str(),
            res.terms.voucher_interval_units,
            res.terms.credit_units
        );
    }
    if let Some(ref proxy) = paid_proxy {
        println!(
            "  Paid 402 proxy : {} -> {} (default {} bits, {} route overrides)",
            proxy.mount_prefix,
            proxy.upstream,
            proxy.default_price.bits(),
            proxy.route_prices.len()
        );
    }
    if let Err(err) = serve_live_wallet_gateway_with_shutdown(
        listeners,
        &w_path,
        target_node,
        network_label,
        network,
        LiveGatewayOptions {
            initial_password: password_opt,
            webhook_url,
            webhook_secret,
            stream_resources,
            http402_prices,
            operator_token,
            paid_proxy,
            enable_public_metrics,
        },
        shutdown,
    ) {
        eprintln!("headless gateway error: {err}");
        process::exit(1);
    }
    if let Some(sig) = signal::signal_name() {
        log_event(
            "info",
            "signal.handled",
            &[("signal", sig), ("mode", "headless")],
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operator_listener_binds_only_to_a_loopback_ip_address() {
        for ok in [
            "127.0.0.1:8081",
            "127.0.0.1:0",
            "127.9.9.9:8081",
            "[::1]:8081",
        ] {
            assert_eq!(admin_bind_problem(ok), None, "{ok}");
        }
        for bad in [
            "0.0.0.0:8081",
            "[::]:8081",
            "192.168.1.20:8081",
            "10.0.0.5:8081",
            "203.0.113.9:8081",
            "[2001:db8::1]:8081",
            "[::ffff:127.0.0.1]:8081",
            "localhost:8081",
            "wallet.example:8081",
            "127.0.0.1",
            "8081",
            "",
        ] {
            assert!(admin_bind_problem(bad).is_some(), "{bad}");
        }
    }

    #[test]
    fn operator_listener_is_off_unless_asked_for_and_never_the_public_one() {
        let only_public = bind_gateway_listeners(Some("127.0.0.1:0"), None);
        assert!(only_public.public_addr().is_some());
        assert_eq!(only_public.wallet_addr(), None);

        let only_admin = bind_gateway_listeners(None, Some("127.0.0.1:0"));
        assert_eq!(only_admin.public_addr(), None);
        assert!(only_admin.wallet_addr().unwrap().ip().is_loopback());

        let both = bind_gateway_listeners(Some("0.0.0.0:0"), Some("127.0.0.1:0"));
        let (public, admin) = (both.public_addr().unwrap(), both.wallet_addr().unwrap());
        assert!(admin.ip().is_loopback());
        assert_ne!(public.port(), admin.port());
    }

    #[test]
    fn secrets_are_never_taken_from_the_command_line() {
        for flag in ["--password", "--webhook-secret"] {
            let why = secret_flag_refused(flag);
            assert!(why.contains("process list"), "{why}");
        }
        assert!(secret_flag_refused("--password").contains("--password-file"));
        assert!(secret_flag_refused("--webhook-secret").contains("--webhook-secret-file"));
        assert_eq!(strip_line_break("s3cret\r\n"), "s3cret");
        assert_eq!(strip_line_break("s3cret\n"), "s3cret");
        assert_eq!(strip_line_break("two words "), "two words ");
        assert_eq!(strip_line_break("a\n\n"), "a\n");
        let path = std::env::temp_dir().join(format!("xcr-gw-secret-{}", process::id()));
        std::fs::write(&path, "correct horse battery staple\n").unwrap();
        assert_eq!(
            read_secret_file("--password-file", path.to_str().unwrap()),
            "correct horse battery staple"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn paid_proxy_cli_flags_validate_and_default_cleanly() {
        assert!(usage_text().contains("--proxy-upstream"));
        assert!(usage_text().contains("--price-bits"));
        assert!(usage_text().contains("--proxy-prefix"));
        assert!(usage_text().contains("--proxy-route"));

        assert_eq!(
            build_paid_proxy_config(None, None, None, Vec::new()).unwrap(),
            None
        );
        assert!(build_paid_proxy_config(None, Some(250), None, Vec::new()).is_err());
        assert!(build_paid_proxy_config(None, None, Some("/v1"), Vec::new()).is_err());

        let default_cfg = build_paid_proxy_config(
            Some("http://127.0.0.1:8000"),
            None,
            None,
            vec![PaidProxyConfig::parse_route_price("/v1/chat=500").unwrap()],
        )
        .unwrap()
        .unwrap();
        assert_eq!(default_cfg.default_price.bits(), DEFAULT_PROXY_PRICE_BITS);
        assert_eq!(
            DEFAULT_PROXY_PRICE_BITS,
            xcr_primitives::MIN_BASE_FEE_BITS * 10
        );
        assert_eq!(default_cfg.mount_prefix, "/proxy");
        assert_eq!(
            default_cfg.price_for_path("/proxy/v1/chat"),
            Some(xcr_primitives::Amount::from_bits(500))
        );

        assert!(
            build_paid_proxy_config(Some("http://169.254.169.254:80"), None, None, Vec::new())
                .is_err()
        );
    }
}
