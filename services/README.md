<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits Gateway (`xcr-gateway`)

`xcr-gateway` is the headless self-hosted HTTP/1.1 & JSON-RPC 2.0 payment infrastructure workspace for **Credits (`XCR`)**, structured into **five focused, acyclic crates**:

| Crate | Modules | Security & Architectural Boundary |
| :--- | :--- | :--- |
| [`crates/xcr-http-kit`](crates/xcr-http-kit) | `http1_framing.rs`, `url_query.rs`, `json.rs`, `http_guard.rs`, `operator.rs`, `jsonrpc.rs`, `server.rs`, `unlock_limiter.rs` | Reusable zero-dependency HTTP/1.1 framing, dual-socket isolation (`Public` vs loopback `Wallet`/`Operator` surface), CSRF/DNS-rebinding/proxy defense, owner-only operator tokens, and JSON-RPC 2.0. **Zero `xcr-wallet` dependency.** |
| [`crates/xcr-tx-broadcaster`](crates/xcr-tx-broadcaster) | `tx_broadcaster.rs` | Keyless public store-and-forward transaction relay desk and SMS multi-part collector (`--relay`). **Zero `xcr-wallet` dependency.** |
| [`crates/xcr-merchant-pos`](crates/xcr-merchant-pos) | `hmac.rs`, `hmac_webhook.rs`, `outbox.rs`, `checkout_intent.rs`, `checkout_index.rs`, `cover_fee.rs`, `invoices.rs`, `merchant.rs`, `pay_widget.rs`, `receipt_desk.rs` | HMAC-SHA256 merchant webhooks, durable 3-day retry outbox, signed checkout intents, in-memory checkout index, background receipt desk, fee sponsorship, QR SVG, travel-rule receipts, private refunds, and proof-of-reserves. |
| [`crates/xcr-http402`](crates/xcr-http402) | `http402_auth.rs`, `reverse_proxy.rs`, `mcp_jsonrpc.rs`, `agent_allowance.rs`, `stream_server.rs`, `stream_client.rs`, `stream_persistence.rs`, `channel_accounting.rs`, `unit_framer.rs`, `micropass.rs` | `HTTP 402 Payment Required` challenges, paid HTTP-402 reverse proxy, metered payment-channel streaming, prompt-injection-guarded `/mcp` AI-agent spending budgets, and `<xcr-micropass>`. |
| [`crates/xcr-gateway`](crates/xcr-gateway) | `lib.rs`, `headless_gateway.rs`, `headless_session.rs`, `main.rs` | Headless Merchant POS, `HTTP 402`, metered stream, `MCP`, and `--relay` binary and library facade (serves zero HTML browser wallet UI). |

Companion standalone repositories extracted from the former monolith:
- [`xcr-org/xcr-web-wallet`](https://github.com/xcr-org/xcr-web-wallet) — Loopback-only HTML/CSS/JS browser wallet UI (`xcr-web-wallet`), `<xcr-micropass>` visitor popup, and standalone practice-chain sandbox.
- [`xcr-org/xcr-explorer`](https://github.com/xcr-org/xcr-explorer) — Keyless read-only public network explorer and `--snapshot` emitter (`xcr-explorer`, zero `xcr-wallet` dependency).
- [`xcr-org/xcr-evm-swaps`](https://github.com/xcr-org/xcr-evm-swaps) — Immutable, ownerless Solidity SHA-256 HTLC atomic-swap contract (`CreditAtomicSwap.sol`) and in-process EVM test suite.

The gateway has zero `crates.io` dependencies; its only external dependencies are the pinned protocol crates of [`xcr-org/xcr-protocol`](https://github.com/xcr-org/xcr-protocol) and [`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core).

## Build

Requires Rust 1.100.0 or later (see `rust-toolchain.toml`):

```bash
cargo build --release -p xcr-gateway
# Or install onto your PATH:
cargo install --locked --path crates/xcr-gateway
```

## Use

### Listeners

`xcr-gateway` isolates public customer traffic from operator administration on two distinct TCP sockets (`xcr_http_kit::GatewayListeners`):

| Flag | Serves | May bind to | Default |
| --- | --- | --- | --- |
| `--http ADDR` | **Public listener.** Customer-facing merchant & paid-API routes only: `/healthz`, `/embed/xcr-checkout.js`, `/embed/xcr-micropass.js`, `/api/invoice-uri`, `/api/qr.svg`, `/api/checkout-status`, `/api/pay-button`, `/api/receipt`, `/api/receipt-key`, `/api/reserves`, `/api/cover-fee`, `/api/402/challenge`, `/api/402/verify`, `/api/402/stream*`, `/api/relay`, `/api/relay-status`, and `/.well-known/xcr-pay.json`, plus optional `/metrics` when `--metrics` or `XCR_GATEWAY_METRICS=1` is set and the paid HTTP-402 reverse proxy under `--proxy-prefix` (default `/proxy`) when `--proxy-upstream` is configured. Every operator/wallet route answers `404`. | Any address. Safe behind a reverse proxy. | `127.0.0.1:8080` when neither flag is given |
| `--admin-http ADDR` *(alias `--wallet-http`)* | **Operator listener.** Headless administration routes (`/healthz`, `/metrics`, `/rpc`, `/mcp`, `/api/state`, `/api/receipts`, `/api/refund`, `/api/reserves/publish`, `/api/agent*`, `/api/wallet/lock`, `/api/wallet/unlock`, `/api/scan-stealth`, `/api/shutdown`). Authenticated with the owner-only operator Bearer token (`Authorization: Bearer <token>`) or `/mcp` agent token (except unauthenticated liveness probe `GET /healthz`). | Loopback IP only (`127.0.0.1:PORT` or `[::1]:PORT`). Hostnames such as `localhost` are refused. | Off unless given |

### Operator & AI-agent authentication

- **Operator token (`<wallet>.operator-token` / `<wallet>.testnet.operator-token`):** Issued fresh at every start in an owner-only file (`0600` on Unix; protected user+`SYSTEM` DACL on Windows). Never printed to stdout/logs. Send `Authorization: Bearer <token>` from local scripts or over an SSH tunnel (`ssh -L 8081:127.0.0.1:8081 shop-host`).
- **AI-agent MCP token (`<wallet>.agent-token` / `<wallet>.testnet.agent-token`):** Opens `POST /mcp` and nothing else—cannot spend from the main Account, export keys, or raise its own spending policy.

```bash
# Read headless gateway state with the operator token
curl -H "Authorization: Bearer $(cat shop.operator-token)" http://127.0.0.1:8081/api/state
```

### AI agents (`POST /mcp`)

`POST /mcp` (`xcr_http402::mcp_jsonrpc`) is a Model Context Protocol server for AI agents paying `HTTP 402` challenges and metered streams from a dedicated derived agent Account (`xcr_http402::ScopedAgentAccount`):
- Enforces per-call caps (default `0.50 XCR`), daily caps (default `5 XCR`), per-minute rate limits (default `30`), optional recipient allowlists, and a pause switch persisted in `<wallet>.agent-policy`.
- Payments above the owner-approval threshold (default `0.10 XCR`) return `awaiting_owner_approval` until approved via `POST /api/agent/approve?id=…&decision=approve|decline`.

### Common commands

```bash
# Headless shop checkout API on public port 8080 + loopback operator API on 8081
xcr-gateway --mainnet --wallet shop.wallet --http 127.0.0.1:8080 --admin-http 127.0.0.1:8081 --webhook https://shop.example/webhooks/xcr --webhook-secret-file shop.whsec

# Public shop checkout API only (no operator listener)
xcr-gateway --mainnet --wallet shop.wallet --http 127.0.0.1:8080 --webhook-secret-file shop.whsec

# Sell a metered SSE stream paid via payment-channel vouchers
xcr-gateway --testnet --wallet seller.wallet --http 127.0.0.1:8080 \
  --stream v1/chat,unit=sse-event,price_pico=250000,interval=20,credit=40,max_units=100000,upstream=http://127.0.0.1:9000/v1/chat

# Keyless public store-and-forward transaction & SMS relay desk
xcr-gateway --relay --testnet --http 0.0.0.0:8080 --data-dir ./relay-data
```

### Options

| Option | Meaning |
| --- | --- |
| `--testnet`, `--mainnet`, `--devnet` | Network profile and key domain (`LocalDevnet` defaults `--node` to `127.0.0.1:9500`). |
| `--node IP:PORT` | Target `xcr-node` UDP RPC address. |
| `--wallet PATH` | Merchant/gateway wallet file (default `./credit.wallet`). |
| `--password-file FILE`, `--password-stdin` | Wallet passphrase read from an owner-only file or stdin (`--password` on the command line is refused). |
| `--webhook URL` | Signed `POST` webhook target (`https://`, or `http://` strictly on loopback), retried up to 3 days via `xcr_merchant_pos::outbox::WebhookOutbox`. |
| `--webhook-secret-file FILE` | Shop HMAC secret (`>= 16` chars, or `XCR_WEBHOOK_SECRET` env var) for signing webhooks and verifying `CheckoutIntent`s. |
| `--proxy-upstream URL` | Turnkey HTTP/1.1 upstream API to monetize behind the paid HTTP-402 reverse proxy (e.g. `http://127.0.0.1:8000[/BASE]`). |
| `--price-bits BITS` | Default per-request price in bits for the paid reverse proxy (default `100000000` = `0.0001 XCR`; requires `--proxy-upstream`). |
| `--proxy-prefix PREFIX` | Public mount prefix for the paid reverse proxy (default `/proxy`, or e.g. `/v1` for AI inference servers; requires `--proxy-upstream`). |
| `--proxy-route PATH=BITS` | Per-endpoint pricing override for the paid reverse proxy (e.g. `/v1/chat=500`; repeatable; requires `--proxy-upstream`). |
| `--402-price RESOURCE=BITS` | Minimum `HTTP 402` resource price (e.g. `/api/v1/pro=5000`; repeatable). |
| `--stream SPEC` | Sell a metered stream (`name,unit=byte|line|sse-event,price_pico=N,interval=N,credit=N,max_units=N,upstream=http://HOST:PORT/PATH`). Repeatable. |
| `--relay` | Run keyless relay desk mode only (`xcr-tx-broadcaster`). |
| `--data-dir PATH` | Storage directory for `--relay` queue persistence (default `./gateway-data`). |
| `--metrics` | Expose Prometheus text exposition metrics at `GET /metrics` on the public `--http` listener (also enabled via `XCR_GATEWAY_METRICS=1`; authenticated `GET /metrics` on `--admin-http` is always enabled). |
| `--version` | Print `xcr-gateway` version and exit. |

### Observability & graceful shutdown

- **Liveness probe (`GET /healthz`):** Always available unauthenticated in both headless gateway mode (`{"ok":true,"mode":"headless","wallet_locked":...}`) and `--relay` mode (`{"ok":true,"mode":"relay"}`).
- **Prometheus metrics (`GET /metrics`):** Serves `text/plain; version=0.0.4` request, status-class, payment-channel voucher, relay, and healthcheck counters (authenticated on `--admin-http`; opt-in on public `--http` / `--relay` via `--metrics` or `XCR_GATEWAY_METRICS=1`).
- **Structured JSON logging:** Set `XCR_LOG_FORMAT=json` to emit single-line JSON lifecycle and error events to `stderr`.
- **Graceful OS signal shutdown:** Handles `SIGINT`, `SIGTERM`, and non-ignored `SIGHUP` on Unix (`sigaction`) and console control events (`Ctrl-C`, `Ctrl-Break`, close, shutdown) on Windows (`SetConsoleCtrlHandler`) to stop accepting connections, drain in-flight sockets, flush accumulated payment-channel vouchers and stream income, and save pending relay queues before exiting.

### Checkout for merchants

1. **Sign a checkout intent on your server** (`xcr_merchant_pos::CheckoutIntent::sign(secret, invoice, amount_bits, expires)`):
   ```python
   import hmac, hashlib, time
   expires = int(time.time()) + 900
   msg = f"xcr-checkout-intent.v1.{amount_bits}.{expires}.{invoice}".encode()
   sig = hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()
   ```
2. **Embed the pay button:**
   ```html
   <script src="https://pay.shop.example/embed/xcr-checkout.js"></script>
   <div class="xcr-pay-button" data-invoice="ORDER-1042" data-amount-bits="4950000000000"
        data-expires="1767225600" data-sig="…64 hex…" data-memo="Indie Game Key"></div>
   ```
3. **Verify each webhook** (`X-XCR-Signature: t=<unix seconds>,v1=<hex>` over `"{t}.{raw body}"`) using `xcr_merchant_pos::verify_webhook` and `ProcessedWebhooks` (check HMAC before parsing JSON, enforce a 5-minute timestamp window, and deduplicate `event.id` atomically).

## Develop

```bash
cargo deny check advisories bans licenses sources
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Related repositories

| Repository | Contents |
| :--- | :--- |
| [`xcr-org/xcr-protocol`](https://github.com/xcr-org/xcr-protocol) | Deterministic consensus, cryptography, zero-knowledge, STARK, PoNC, and wire-protocol crates |
| [`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core) | Runtime node (`xcr-node`), CLI (`xcr-cli`), wallet SDK (`xcr-sdk`), and release verifier |
| [`xcr-org/xcr-gateway`](https://github.com/xcr-org/xcr-gateway) (this repository) | Headless HTTP/1.1 & JSON-RPC 2.0 workspace (`xcr-http-kit`, `xcr-tx-broadcaster`, `xcr-merchant-pos`, `xcr-http402`, `xcr-gateway`) |
| [`xcr-org/xcr-web-wallet`](https://github.com/xcr-org/xcr-web-wallet) | Loopback browser wallet UI (`xcr-web-wallet`), `<xcr-micropass>` popup, and standalone practice-chain sandbox |
| [`xcr-org/xcr-explorer`](https://github.com/xcr-org/xcr-explorer) | Keyless public network explorer and `--snapshot` emitter (`xcr-explorer`) |
| [`xcr-org/xcr-evm-swaps`](https://github.com/xcr-org/xcr-evm-swaps) | Ownerless Solidity SHA-256 HTLC atomic-swap contract (`CreditAtomicSwap.sol`) |
| [`xcr-org/xcr-websites`](https://github.com/xcr-org/xcr-websites) | Credits websites (`xcr-credits.com`, `.org`, `.dev`, `.net`) and documentation generator |

## Security & Audit Posture

- **Zero third-party dependencies:** `xcr-gateway` has zero `crates.io` dependencies (enforced in CI via `cargo deny check`) and compiles cleanly against Rust `1.100.0` with `clippy::unwrap_used`, `clippy::expect_used`, and `clippy::panic` denied in production code.
- **Hand-rolled zero-dependency cryptography:** All cryptographic primitives (ChaCha20-Poly1305 AEAD, SHA-256/SHA-512, HMAC-SHA256, Argon2id, Curve25519, ML-KEM, ML-DSA, SLH-DSA) come from Credits' first-party zero-dependency `xcr-protocol` / `xcr-crypto` crates and local HMAC wrappers. Formal third-party cryptographic and runtime security audits are scheduled prior to Mainnet Genesis (`2027-01-01T00:00:00Z`).
- **`unsafe` isolation:** All four library crates (`xcr-http-kit`, `xcr-tx-broadcaster`, `xcr-merchant-pos`, `xcr-http402`) and `crates/xcr-gateway/src/lib.rs` enforce `#![forbid(unsafe_code)]`. Only the binary-only module `crates/xcr-gateway/src/signal.rs` is permitted scoped `unsafe` FFI to install async-signal-safe OS termination handlers (`sigaction` on Unix, `SetConsoleCtrlHandler` on Windows).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security vulnerabilities privately via [GitHub Security Advisories](https://github.com/xcr-org/xcr-core/security/advisories/new) (see `SECURITY.md` in `xcr-org/xcr-core`).

## Licence

Licensed under **Apache-2.0**. See [`LICENSE`](LICENSE), [`LICENSING.md`](LICENSING.md), and [`TRADEMARK.md`](TRADEMARK.md).
