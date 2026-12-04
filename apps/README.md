<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits Desktop (`xcr-desktop`)

Credits Desktop is the desktop wallet for **Credits (`XCR`)** on Windows, macOS and Linux. It includes:

- the wallet: send, receive and request XCR and tokens, with a review step before anything is signed;
- more ways to pay (Pay, More): cash links with a PIN told separately, metered cheques paid by the reading, pre-signed transfers that can wait for a date and be cancelled by their lane, limited keys for spending or for trading inside a price band, and covered fees;
- tills for shops (Pay, Request, Tills): payment links and QR codes labelled with a till or order, payments in shown with their label, and refunds reviewed before they leave, on this computer's own payment lane when several devices refund from one wallet;
- Lightning invoices (Pay, More): pay a shop's Lightning invoice with XCR through someone who has Lightning. You agree an amount with them and lock the XCR on the Credits chain to the invoice's payment hash; they pay the invoice from their own Lightning wallet and claim the XCR with the payment's proof, and if they don't before the time limit (always before the invoice runs out, at most a day) the app takes it back for you. The card shows the rate beside the network's reference price, and warns when it is more than 15% off. The person with Lightning pastes your code, and the app checks the lock on the network before they pay (for this wallet, this invoice, this amount, at least 10 minutes left) and checks the proof before claiming. The lock is public and carries the invoice's payment hash, which links the Lightning payment to your wallet; the card says so. The code is `xcrlnpay1_<lock ID, 64 hex>_<XCR in bits (1 XCR = 1,000,000 bits)>_<invoice, lower case>`, the same as Credits Mobile's. There is no way to find someone with Lightning in the app, and it doesn't talk to Lightning itself. The list is an encrypted file per wallet and network, and the duress PIN's decoy has its own;
- the built-in exchange: swaps, limit orders, cross-chain atomic swaps and peer-to-peer cash trades;
- the 24-hour Safety Vault and liquidity pools;
- Together: hold a payment for someone, pool money towards a goal (paid all at once, or in stages that backers can stop), split costs with friends and settle up, and burn with a receipt;
- a scam shield (Security and recovery, Everyday payments) that holds large payments to new recipients for a cancel window and can tell a co-pilot you choose, who can ask you to cancel, cancel with a code you give them, or cancel by themselves once you register their code on the network; and the co-pilot's side under Family and emergencies, People I look after;
- estate cards (Security and recovery, Savings and heirs): split what an heir needs into K-of-N cards to hand to people you trust, and, as an heir, add the cards you were given and claim;
- Silent SOS (Security and recovery, Family and emergencies): when your duress PIN is used, your guardians are quietly told and their app cancels a forced vault withdrawal; and the guardian's side, with its alerts;
- a metal plate backup (Security and recovery, Checkup, under Recovery phrase): the same secret as the 24 words as 44 three-digit groups to stamp or engrave, of which up to 8 can be lost; and, when restoring at setup, a plate typed group by group (or pasted as an `xcrcentury1_` code) and a phrase with words missing or half legible, narrowed by the words that fit and the checksum and, for two missing words, by an address you know, all worked out on this computer;
- a tax report (Activity, Tax report): one UTC year of XCR received, sent and paid in fees, valued in USD, EUR, AUD, GBP, NZD or CAD, with the gain or loss on what left by first in, first out or average cost, worked out on this computer; the network's reference price is written down beside each new payment, any payment can be priced or corrected by hand (marked as yours), payments still without a price are listed first, and it saves as a spreadsheet (CSV). It is a record, not tax advice;
- an outbox (Node, Outbox): payments signed to send later and codes kept to pass on for someone else wait there, each saying what it is, who it pays, how much and where it stands (waiting, sent, accepted by the network, or refused and why); when the app reaches the network it sends each one once, checks first whether the network already has it, waits longer after each failed try and, after 4, stops and offers Try again or Remove. It is an encrypted file per wallet and network, and the duress PIN's decoy has its own. Sending a code by text message says how many messages it takes and that a gateway needs all of them, in any order. There is no radio or mesh networking: codes travel by camera, copy and paste, or text message;
- use this computer from your phone (Node, Use this computer from your phone): each network's node keeps one port, chosen once (the usual 9501 or 9500 if free) and changeable if another program takes it; the card shows a QR code and copyable code (`xcrhome1_`) with the network and this computer's addresses on the local network, which Credits Mobile scans or pastes (You, Settings, Your computer) to use this node first while it answers. It says plainly that the phone talks to the computer unencrypted over the local network, so only on a network you trust, and that the phone can't control the computer. **Send rewards to a phone:** paste the phone wallet's 66-character key, read where rewards go (the phone wallet's short address and its ending, to compare with the phone) and that this computer can't spend them, then choose; Keep rewards on this computer switches back. The choice is per wallet and network, so the duress PIN's decoy has its own, and on mainnet it is the only way the node earns without this computer's own wallet having passed its key check. Turning earning on or off from the phone is not built: it needs an authenticated, encrypted channel that core doesn't have;
- Home's "Needs you": one list, most urgent first, of everything waiting on you across these features, each row opening where it is done;
- a calm security checkup (Security and recovery, Checkup): what is in place and what is left, including a check of your written recovery phrase by picking 3 words from a few choices, with every safeguard one click away and every feature findable from the command palette (Ctrl+K);
- after each action, a message that says what happened and what happens next, with Undo (through the review) for a cancellable send or a metered cheque just written;
- an embedded node that mines and proves in the background, with a `wgpu` compute prover;
- Other assets, an optional wallet for Bitcoin, Litecoin, Ether, USDC, USDT, Solana and XRP that is off until you turn it on;
- an updater for Windows, macOS and Linux that asks before it installs anything, and installs only releases signed by the release authority;
- the command line tool `xcr-cli` (wallets, payments, cheques, cold signing, release checks and more), built from the same xcr-core as the app and kept up to date with it. See [Command line tool](#command-line-tool).

The application forbids `unsafe` code. Its source is on the `main` branch. The `desktop-binaries` branch holds only the signed update manifest that installed apps read; if GitHub shows you that branch, switch to `main`.

## Install

Each release has its own installer, which installs that release and no other. Replace `<tag>` with a tag from the [releases page](https://github.com/xcr-org/xcr-desktop/releases), for example `desktop-0.5.204`.

**Windows (64-bit x86):**

```powershell
irm https://github.com/xcr-org/xcr-desktop/releases/download/<tag>/install-desktop.ps1 | iex
```

**macOS (Apple Silicon or Intel) and Linux (x86-64):**

```bash
curl --proto '=https' --tlsv1.2 -fsSL \
  https://github.com/xcr-org/xcr-desktop/releases/download/<tag>/install-desktop.sh | bash
```

What the installers check before they install anything:

- The download's SHA-256 matches `SHA256SUMS.txt` from the same release.
- On Windows, the SHA-256 and build number also match the signed `desktop-update.manifest`. If `xcr-cli` is installed (from an earlier install, or on your PATH), the installer verifies the release authority's signatures on that manifest.
- If the GitHub CLI is installed and signed in, the installer verifies the binary's build-provenance attestation. To make this check mandatory, pass `-RequireAttestation` (PowerShell, when you run a downloaded copy of the script) or set `XCR_REQUIRE_ATTESTATION=1` (shell).

The Windows installer puts `xcr-desktop.exe` and `xcr-cli.exe` in `%LOCALAPPDATA%\Programs\Credits`, adds that folder to your user PATH, and adds Desktop and Start Menu shortcuts. On macOS the shell installer puts `Credits.app` in `~/Applications` (or `XCR_APP_DIR`), checks its code signature, and links `xcr-desktop` to it in `~/.local/bin`. On Linux it puts `xcr-desktop` and `xcr-cli` in `~/.local/bin`. Set `XCR_INSTALL_DIR` to use another folder than `~/.local/bin`. The shell installer tells you if that folder is not on your PATH.

The copies of the installers in `scripts/` carry no release tag. They need one from you (`-ReleaseTag <tag>` or `XCR_DESKTOP_TAG=<tag>`). Without a tag, `scripts\install-desktop.ps1` run from a checkout installs your own build of the source.

## Command line tool

Every release includes `xcr-cli`, the Credits command line tool from [`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core). It is built in the same release run, from the same `Cargo.lock`, so it is exactly the xcr-core that the app uses. Open a new terminal after installing and run `xcr-cli` to list its commands, for example:

```bash
xcr-cli --version
xcr-cli balance --wallet my.wallet
xcr-cli release-verify desktop-update.manifest <file>
```

Where it is and how it stays up to date:

| | Where | Updates |
|---|---|---|
| Windows | `%LOCALAPPDATA%\Programs\Credits\xcr-cli.exe`, on your user PATH | The app carries the tool inside `xcr-desktop.exe`, and the installer has it write the tool beside itself (`xcr-desktop.exe --install-cli`). After an update, the new app replaces it when it starts. |
| macOS | `Credits.app/Contents/MacOS/xcr-cli`. To run it by name: `ln -s ~/Applications/Credits.app/Contents/MacOS/xcr-cli ~/.local/bin/xcr-cli` | It is part of the signed `Credits.app`, so an update replaces it with the bundle, and the link keeps working. |
| Linux | `~/.local/bin/xcr-cli`, beside `xcr-desktop` | As on Windows. |

Because the tool is inside the file that the release manifest signs (the executable on Windows and Linux, the `Credits.app` zip on macOS), the release authority's signatures and the app's update checks cover it too. There is nothing extra to sign or verify.

When it starts, the app only replaces the copy that it wrote last (it keeps that copy's SHA-256 in `bundled-cli.sha256` in its data folder); it never adds one by itself, so a copy of the app opened from your Downloads folder leaves nothing else there. If you installed `xcr-cli` another way into the same folder, for example with xcr-core's `install.sh`, the app and the installers leave it alone. To replace it with the app's copy, run `xcr-desktop --install-cli --replace`.

If you updated in the app from a release before the tool was included, run the new release's installer once, or run `xcr-desktop --install-cli` (on Windows, also add `%LOCALAPPDATA%\Programs\Credits` to your PATH, which the installer does for you). From then on, updates keep the tool current.

An everyday build from source carries no tool; build it with `cargo build --release --locked -p xcr-cli`. To build an app that carries it, as the release does, build `xcr-cli` first and set `XCR_DESKTOP_BUNDLED_CLI` to its path when you build `xcr-desktop`.

## Build from source

You need Rust 1.88 or later. On Linux, also install the GUI headers: `pkg-config libx11-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libwayland-dev libgl1-mesa-dev`.

```bash
# Run Credits Desktop
cargo run --release -p xcr-desktop

# Open on a particular screen (home, activity, pay, trade, grow, other-assets, together,
# split, ownership, mining, node, security, settings, advanced)
cargo run --release -p xcr-desktop -- --tab pay

# Print the version and build number
cargo run --release -p xcr-desktop -- --version
```

The app keeps its data in `%APPDATA%\Credits` on Windows, `~/Library/Application Support/Credits` on macOS and `~/.credits-desktop` on Linux.

## Develop

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Check dependencies for known vulnerabilities, banned crates and unknown sources (deny.toml)
cargo deny check advisories bans sources
```

`.github/workflows/ci.yml` runs these checks on Linux, Windows and macOS.

- **Dependency pins:** `crates/xcr-desktop/Cargo.toml` pins [`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core) by a `core-X.Y.Z` tag and [`xcr-org/xcr-ui`](https://github.com/xcr-org/xcr-ui) by a `ui-X.Y.Z` tag. After you change a tag, run `cargo fetch` so that `Cargo.lock` follows.
- **Build number:** `BUILD_NUMBER` is the sequential desktop build. It is compiled into the version that the app shows, and the updater compares it with the build number of a release.

## Updates and security

- **You decide:** when you open the app (and every 30 minutes after), it checks for a newer release and, if there is one, shows **A new update is available.** with **Update now** and **Later**. It never installs an update without **Update now**. **Later** reminds you again once 24 hours have passed (the first time the app is open after that), or straight away if you click the update button in the top bar. (Updates that install themselves are for nodes, not this app.) **Settings → Updates → Download updates on their own** only decides whether the download starts before you answer.
- **Signed updates:** the app reads `desktop-update.manifest` (`XCR_UPDATE_V1`) and uses an update only if the manifest carries a valid classical signature and a valid quantum-safe signature from the release keys compiled into the app, its build number is higher than the app's own, it signs a build for the app's own OS and architecture, and the download's SHA-256 is the one that the manifest signs for that build. The app checks the downloaded file again immediately before it replaces itself.
- **Platforms:** one signed manifest carries a build for Windows (x86-64), macOS (Apple Silicon and Intel) and Linux (x86-64), so in-app updates reach all of them. On Windows the app renames its running `.exe` aside and writes the new one. On Linux it writes the new executable beside the old one and renames it into place. On macOS the update is a whole signed `Credits.app`: the app unpacks it beside the running one, checks it with `codesign --verify --deep --strict`, and swaps the two bundle folders, so the bundle's code signature stays intact. Each then restarts. Linux on ARM has no release build yet; build it from source.
- **macOS installs from before:** a copy installed as a bare `xcr-desktop` executable (by an installer older than this one) can't swap a bundle. Run the installer of the newer release once; it installs `Credits.app`, which updates itself from then on.
- **Independent updates:** a desktop release does not reset your data and does not need network-wide coordination. A manifest can name an epoch by which the release must be installed, and the app then shows "Required before epoch N" beside the update.
- **Secrets in memory:** seeds and recovery-phrase buffers are held in `ZeroizingSeed` and wiped when dropped.
- **Embedded node:** the app stops its background node with the node's authenticated local shutdown request (`xcr_cli::cli_shutdown_daemon`).
- **Network transport:** downloads made through the system `curl` (updates, and the Bitcoin checks for atomic swaps) are restricted to HTTPS with TLS 1.2 or later. Other assets uses `rustls`. `deny.toml` bans OpenSSL from the dependency tree.

## Release

Release binaries are built by CI, never on a developer machine. The signing keys are never in CI.

1. Run `scripts\publish-desktop-release.ps1 -BumpBuild`. It adds one to `BUILD_NUMBER` and prints the next commands. Commit the change, push `main`, then push the tag `desktop-<major>.<minor>.<BUILD_NUMBER>`.
2. The tag starts `.github/workflows/release.yml`. The workflow checks that the tag matches `Cargo.toml` and `BUILD_NUMBER`, that the build number is higher than every published release, and that the app pins the real release keys. It then builds the Windows, macOS (Apple Silicon and Intel) and Linux binaries and `xcr-cli` from the tagged commit with `--locked`, puts `xcr-cli` inside the Windows and Linux executables (and checks that each one installs it), packs each macOS binary and its `xcr-cli` into a signed `Credits.app` (zipped), attests every file's build provenance, and stages a **draft** GitHub Release with them, `SHA256SUMS.txt` and the two installers fixed to that tag. The workflow's header says which Apple secrets turn on Developer ID signing and notarization; without them `Credits.app` is signed ad hoc, which in-app updates don't mind.
3. On the machine that holds the offline release keys, run `scripts\publish-desktop-release.ps1 -ReleaseTag <tag>`. The script:
   1. downloads the draft's files and checks them against `SHA256SUMS.txt` and their build-provenance attestations;
   2. signs one `desktop-update.manifest` with an entry (address and SHA-256) for each of Windows, macOS Apple Silicon, macOS Intel and Linux (`xcr-cli release-sign --artifact`, from xcr-core `main`), and verifies every file against it the way an installed app does (`xcr-cli release-verify --target`);
   3. attaches the manifest to the release and publishes it;
   4. commits the manifest, and no binary, to the `desktop-binaries` branch of this repository and of `xcr-org/xcr-core`, which is where installed apps look for it.

To verify a downloaded binary yourself:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify <file> --repo xcr-org/xcr-desktop
xcr-cli release-verify desktop-update.manifest <file>
```

## Documentation

- [`docs/DESIGN.md`](docs/DESIGN.md): the design system that the apps and websites share. The master copy is in [`xcr-org/xcr-ui`](https://github.com/xcr-org/xcr-ui/blob/main/docs/DESIGN.md).

## Related repositories

| Repository | Contents |
| :--- | :--- |
| [`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core) | Core protocol, node (`xcr-node`), command-line wallet (`xcr-cli`), wallet SDK (`xcr-sdk`) and protocol specifications |
| [`xcr-org/xcr-gateway`](https://github.com/xcr-org/xcr-gateway) | Self-hosted merchant gateway (`xcr-gateway`): checkout and `HTTP 402` payment endpoints, browser wallet, practice-network explorer feed and the EVM atomic-swap contract |
| [`xcr-org/xcr-ui`](https://github.com/xcr-org/xcr-ui) | Shared design system (`xcr-ui`), mobile wallet engine (`xcr-mobile`) and multi-chain wallet library (`xcr-multichain`) |
| [`xcr-org/xcr-desktop`](https://github.com/xcr-org/xcr-desktop) (this repository) | Credits Desktop (`xcr-desktop`) for Windows, macOS and Linux, and its signed update manifests |
| [`xcr-org/xcr-ios`](https://github.com/xcr-org/xcr-ios) | Credits for iPhone and iPad (`xcr-ios`) |
| [`xcr-org/xcr-android`](https://github.com/xcr-org/xcr-android) | Credits for Android (`xcr-android`) |
| [`xcr-org/xcr-web`](https://github.com/xcr-org/xcr-web) | The Credits websites (`xcr-credits.com`, `.org`, `.dev`, `.net`) and brand kit |

## Contributing

Pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md) and the project's [governance and release process](https://github.com/xcr-org/xcr-core/blob/main/docs/GOVERNANCE.md). Please report security issues privately through [GitHub Security Advisories](https://github.com/xcr-org/xcr-core/security/advisories/new).

## Licence

Licensed under **Apache-2.0**. See [`LICENSE`](LICENSE) and [`LICENSING.md`](LICENSING.md). Use of the brand is governed by [`TRADEMARK.md`](TRADEMARK.md).
