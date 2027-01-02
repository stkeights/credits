// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 Credits

//! Loopback browser wallet & standalone practice-chain CLI entrypoint (`xcr-web-wallet`).

#![forbid(unsafe_code)]

use std::env;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{self, Command};

use xcr_web_wallet::live_wallet::{LiveGatewayOptions, serve_live_wallet_gateway_with_options};
use xcr_web_wallet::operator::{
    OperatorToken, agent_token_path_for_wallet, token_path_for_data_dir, token_path_for_wallet,
};
use xcr_web_wallet::{GatewayListeners, serve_gateway_with_token};

fn is_safe_browser_target(target: &str) -> bool {
    !target.is_empty()
        && target.len() <= 2_048
        && !target.bytes().any(|b| {
            b < 0x20
                || b == 0x7f
                || matches!(
                    b,
                    b'|' | b'&'
                        | b';'
                        | b'<'
                        | b'>'
                        | b'^'
                        | b'%'
                        | b'!'
                        | b'$'
                        | b'`'
                        | b'"'
                        | b'\''
                )
        })
}

fn try_open_browser(url: &str) {
    if !is_safe_browser_target(url) {
        eprintln!("refusing to open browser target containing unsafe characters");
        return;
    }
    if cfg!(target_os = "windows") {
        // Avoid cmd.exe shell parsing completely; invoke URL/file handler directly.
        let _ = Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn();
    } else if cfg!(target_os = "macos") {
        let _ = Command::new("open").arg(url).spawn();
    } else {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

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
    let mut raw = text.into_bytes();
    xcr_crypto::zeroize_bytes(&mut raw);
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
    let mut raw = line.into_bytes();
    xcr_crypto::zeroize_bytes(&mut raw);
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

const DEFAULT_WALLET_ADDR: &str = "127.0.0.1:8080";

fn bind_or_exit(flag: &str, addr: &str) -> TcpListener {
    TcpListener::bind(addr).unwrap_or_else(|e| {
        eprintln!("failed to bind {flag} {addr}: {e}");
        process::exit(1);
    })
}

fn wallet_bind_problem(addr: &str) -> Option<String> {
    match addr.parse::<SocketAddr>() {
        Err(_) => Some(format!(
            "--wallet-http needs an IP address and port on this computer, for example 127.0.0.1:8081 (got '{addr}')."
        )),
        Ok(a) if !a.ip().is_loopback() => Some(format!(
            "--wallet-http {addr}: the wallet page is only served on this computer (127.0.0.1 or [::1]). \
             To use it from another machine, tunnel to it (for example `ssh -L 8081:127.0.0.1:8081 HOST`). \
             Customers reach the checkout API on --http, which never serves the wallet."
        )),
        Ok(_) => None,
    }
}

fn bind_wallet_listeners(public: Option<&str>, wallet: Option<&str>) -> GatewayListeners {
    // When neither flag is given on `xcr-web-wallet`, bind the loopback wallet listener by default!
    let wallet = match (public, wallet) {
        (None, None) => Some(DEFAULT_WALLET_ADDR),
        (_, w) => w,
    };
    let Some(wallet) = wallet else {
        return GatewayListeners::public_only(bind_or_exit(
            "--http",
            public.unwrap_or(DEFAULT_WALLET_ADDR),
        ));
    };
    if let Some(problem) = wallet_bind_problem(wallet) {
        eprintln!("{problem}");
        process::exit(2);
    }
    let wallet = bind_or_exit("--wallet-http", wallet);
    match public {
        Some(public) => GatewayListeners::both(bind_or_exit("--http", public), wallet),
        None => GatewayListeners::wallet_only(wallet),
    }
}

fn print_listeners(
    listeners: &GatewayListeners,
    token_path: &std::path::Path,
    open: bool,
) -> Option<(OperatorToken, Option<String>)> {
    let login = listeners.wallet_addr().map(|a| {
        let mut token = OperatorToken::issue(token_path).unwrap_or_else(|e| {
            eprintln!(
                "failed to write the operator token to {}: {e}",
                token_path.display()
            );
            process::exit(1);
        });
        let launcher = open.then(|| {
            let launcher = PathBuf::from(format!("{}.html", token_path.display()));
            if let Err(e) = token.write_login_launcher(a, &launcher) {
                eprintln!("failed to write {}: {e}", launcher.display());
                process::exit(1);
            }
            launcher.display().to_string()
        });
        (token, launcher, a)
    });
    match &login {
        Some((_, _, a)) => {
            println!("  Wallet page    : http://{a}  (this computer only)");
            println!(
                "  Wallet login   : --open, or http://{a}/login#<token>  (token in {}; programs send Authorization: Bearer <token>)",
                token_path.display()
            );
        }
        None => {
            println!("  Wallet page    : off  (start with --wallet-http 127.0.0.1:PORT to open it)")
        }
    }
    match listeners.public_addr() {
        Some(a) => println!("  Public checkout: http://{a}  (shop endpoints only, no wallet)"),
        None => println!("  Public checkout: off  (add --http ADDR to serve customers)"),
    }
    login.map(|(token, launcher, _)| (token, launcher))
}

fn main() {
    let mut public_bind: Option<String> = None;
    let mut wallet_bind: Option<String> = None;
    let mut data_dir = PathBuf::from("./gateway-data");
    let mut open_browser = false;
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
    let mut stream_resources = Vec::new();

    let args: Vec<String> = env::args().skip(1).collect();
    if matches!(
        args.first().map(String::as_str),
        Some("--version" | "-V" | "version")
    ) {
        println!("xcr-web-wallet {}", xcr_primitives::FULL_VERSION);
        return;
    }

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--http" if i + 1 < args.len() => {
                public_bind = Some(args[i + 1].clone());
                i += 2;
            }
            "--wallet-http" if i + 1 < args.len() => {
                wallet_bind = Some(args[i + 1].clone());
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
                i += 1;
            }
            "--devnet" => {
                wallet_mode = true;
                network = xcr_consensus::NetworkProfile::LocalDevnet;
                network_label = String::from("Local devnet");
                i += 1;
            }
            "--mainnet" => {
                wallet_mode = true;
                network = xcr_consensus::NetworkProfile::Mainnet;
                network_label = String::from("Mainnet");
                i += 1;
            }
            "--open" => {
                open_browser = true;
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
                match xcr_web_wallet::agent_stream::StreamResource::parse_spec(&args[i + 1]) {
                    Ok(res) => stream_resources.push(res),
                    Err(e) => {
                        eprintln!("invalid --stream '{}': {e}", args[i + 1]);
                        process::exit(2);
                    }
                }
                i += 2;
            }
            other => {
                eprintln!(
                    "Usage: xcr-web-wallet [--wallet-http 127.0.0.1:8080] [--http 127.0.0.1:8081] [--testnet | --devnet | --mainnet] [--node IP:PORT] [--wallet PATH] [--password-file FILE | --password-stdin] [--webhook https://HOST/PATH] [--webhook-secret-file FILE] [--stream SPEC]... [--open] [--data-dir PATH] (got '{other}')"
                );
                process::exit(2);
            }
        }
    }

    const MAKE_ONE: &str = "Use a long random value that your server also knows, for example the output of `openssl rand -hex 32`, and keep it private.";
    if let Some(url) = &webhook_url
        && let Err(e) = xcr_web_wallet::webhook::check_webhook_url(url)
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
            if let Err(e) = xcr_web_wallet::webhook::check_webhook_secret(&s) {
                eprintln!("webhook secret: {e}. {MAKE_ONE}");
                process::exit(2);
            }
            s
        }
    };

    if open_browser && public_bind.is_some() && wallet_bind.is_none() {
        eprintln!(
            "--open opens the wallet page, which is off when only --http is given. Add --wallet-http 127.0.0.1:PORT."
        );
        process::exit(2);
    }

    if !stream_resources.is_empty()
        && !(wallet_mode || live_node_addr.is_some() || wallet_path.is_some())
    {
        eprintln!("--stream needs a live wallet: add --testnet, --mainnet, --node or --wallet.");
        process::exit(2);
    }

    if wallet_mode || live_node_addr.is_some() || wallet_path.is_some() {
        let w_path = wallet_path.unwrap_or_else(|| PathBuf::from("./credit.wallet"));
        xcr_wallet::set_cli_network(network);
        let target_node = live_node_addr.unwrap_or_else(|| match network {
            xcr_consensus::NetworkProfile::LocalDevnet => SocketAddr::from(([127, 0, 0, 1], 9500)),
            _ => xcr_wallet::cli_wallet_node(&w_path),
        });
        println!("==========================================================================");
        println!("  Credits (∀ / XCR) — Loopback Browser Wallet & POS Terminal");
        println!("  Connected Node : {target_node} ({network_label})");
        println!("  Wallet Seed    : {}", w_path.display());
        let listeners = bind_wallet_listeners(public_bind.as_deref(), wallet_bind.as_deref());
        let login = print_listeners(
            &listeners,
            &token_path_for_wallet(&w_path, network),
            open_browser,
        );
        if login.is_some() {
            println!(
                "  AI agents (MCP): POST /mcp with Authorization: Bearer <token in {}>",
                agent_token_path_for_wallet(&w_path, network).display()
            );
        }
        println!("==========================================================================");
        if let Some((_, Some(launcher))) = &login {
            try_open_browser(launcher);
        }
        if let Err(err) = serve_live_wallet_gateway_with_options(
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
                http402_prices: Vec::new(),
                operator_token: login.map(|(token, _)| token),
            },
        ) {
            eprintln!("browser wallet error: {err}");
            process::exit(1);
        }
        return;
    }

    println!("==========================================================================");
    println!("  Credits (∀ / XCR) — Standalone Practice-Chain Browser Wallet");
    let listeners = bind_wallet_listeners(public_bind.as_deref(), wallet_bind.as_deref());
    let login = print_listeners(
        &listeners,
        &token_path_for_data_dir(&data_dir),
        open_browser,
    );
    println!("==========================================================================");
    if let Some((_, Some(launcher))) = &login {
        try_open_browser(launcher);
    }

    if let Err(err) = serve_gateway_with_token(listeners, &data_dir, login.map(|(token, _)| token))
    {
        eprintln!("standalone browser wallet error: {err}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wallet_page_binds_only_to_a_loopback_ip_address() {
        for ok in [
            "127.0.0.1:8081",
            "127.0.0.1:0",
            "127.9.9.9:8081",
            "[::1]:8081",
        ] {
            assert_eq!(wallet_bind_problem(ok), None, "{ok}");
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
            assert!(wallet_bind_problem(bad).is_some(), "{bad}");
        }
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
    }

    #[test]
    fn browser_launcher_rejects_shell_metacharacters() {
        assert!(is_safe_browser_target("http://127.0.0.1:8080/login"));
        assert!(is_safe_browser_target(
            r"C:\Users\alice\.xcr\wallet.token.html"
        ));
        for bad in [
            "",
            "http://127.0.0.1:8080/login&calc.exe",
            "http://127.0.0.1:8080/login|whoami",
            r"C:\tmp\a&calc.html",
            "http://127.0.0.1:8080/\r\nSet-Cookie: a=1",
            "http://127.0.0.1:8080/$(id)",
            "http://127.0.0.1:8080/`id`",
            "http://127.0.0.1:8080/%TEMP%",
        ] {
            assert!(!is_safe_browser_target(bad), "should reject {bad:?}");
        }
    }
}
