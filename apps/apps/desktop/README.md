<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits Desktop (`xcr-desktop`)

Credits Desktop is the windowed wallet for **Credits (`XCR`)**. It is not the launch release. At launch, Credits publishes the command-line wallet (`xcr-cli`) and **Credits Console** (`xcr-console`, the unified terminal wallet, miner and server node) for Linux and Windows. This app follows that, Linux first and then Windows, with a gap after launch and another gap before Windows. Android follows those, and Mac, iPhone and iPad are last. Each step waits until the one before it has been out long enough to see how people use it. It includes:

- the wallet: send, receive and request XCR and tokens, with a review step before anything is signed;
- payment links: `xcr:` links (the **Open in Credits** button on the website's pay page, links in emails and chats) open Credits on Pay, Send, filled in for you to check and review; see [Payment links](#payment-links);
- more ways to pay (Pay, More): cash links with a PIN told separately, metered cheques paid by the reading, pre-signed transfers that can wait for a date and be cancelled by their lane, limited keys for spending or for trading inside a price band, and covered fees;
- tills for shops (Pay, Request, Tills): payment links and QR codes labelled with a till or order, payments in shown with their label, and refunds reviewed before they leave, on this computer's own payment lane when several devices refund from one wallet;
- warranty cards (Pay, Request, Warranty cards; Activity, Warranties): a shop issues a warranty for a sale as a deed the customer holds, with the card's exact text shown before the review, and hands the card over as text or a QR code; the customer keeps cards in an encrypted book per wallet and shows them at the shop; anyone checks a card against the network, and Ownership's content check under a deed's Details accepts the card's text too, with or without its "Deed id" line; a shop's "void" mark stays on its own computer, since a deed can't be taken back;
- Lightning invoices (Pay, More): pay a shop's Lightning invoice with XCR through someone who has Lightning. You agree an amount with them and lock the XCR on the Credits chain to the invoice's payment hash; they pay the invoice from their own Lightning wallet and claim the XCR with the payment's proof, and if they don't before the time limit (always before the invoice runs out, at most a day) the app takes it back for you. The card shows the rate beside the network's reference price, and warns when it is more than 15% off. The person with Lightning pastes your code, and the app checks the lock on the network before they pay (for this wallet, this invoice, this amount, at least 75 minutes left) and checks the proof before claiming. The lock is public and carries the invoice's payment hash, which links the Lightning payment to your wallet; the card says so. The code is `xcrlnpay1_<lock ID, 64 hex>_<XCR in bits (1 XCR = 1,000,000,000,000 bits)>_<invoice, lower case>`, the same as Credits Mobile's. There is no way to find someone with Lightning in the app, and it doesn't talk to Lightning itself. The list is an encrypted file per wallet and network, and the duress PIN's decoy has its own;
- the built-in exchange: swaps, limit orders, a spread bot whose key trades only inside the prices and daily limits you confirm before it starts (when the price leaves them it stops and says so, and you change the limits or stop it), cross-chain atomic swaps and peer-to-peer cash trades. A swap, a converting payment and a bundle's buys and sells offer the same price room (how far the price may move before the trade is refused): 0.5%, 1% or 3%, 1% to start;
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
- Activity, This session: what came in and went out since Credits opened, newest first. A figure on the right is always signed (+ in, − out); a swap signs its XCR side ("Swapped XCR for 196 USDX", −100.00 XCR); a message that doesn't say which way its amount went keeps the amount in its words; and a rise in the balance that a balance reading can't attribute (a payment or a reward) reads "Received or earned";
- a sidebar that keeps every destination in view without scrolling down to the smallest window (960 × 600): below the usual size its rows tighten to 32 px, and at the smallest hairlines stand in for the group titles;
- a calm security checkup (Security and recovery, Checkup): what is in place and what is left, including a check of your written recovery phrase by picking 3 words from a few choices, with every safeguard one click away and every feature findable from the command palette (Ctrl+K);
- after each action, a message that says what happened and what happens next, with Undo (through the review) for a cancellable send or a metered cheque just written;
- an embedded node that mines and proves in the background, with a `wgpu` compute prover;
- Other assets, an optional Bitcoin and Litecoin wallet that is off until you turn it on. Additional chains are not available until reviewed;
- an updater that asks before it installs anything, and installs a release only when the pinned authentication key and the release key both approve it (the app accepts either a valid pinned launch key (`04...`) or a `k`-of-`n` release policy (`05...`), and checks and installs no update under a placeholder or malformed key);
- the command line tool `xcr-cli` (wallets, payments, cheques, cold signing, release checks and more), built from the same xcr-core as the app and kept up to date with it. See [Command line tool](#command-line-tool).

The application forbids `unsafe` code. Build it from this source. There is no executable branch.

## Install

Build from source with Rust 1.100.0 or later. This checkout pins `xcr-protocol`, `xcr-core` and `xcr-ui` by commit hash in `crates/xcr-desktop/Cargo.toml`.

```bash
cargo run --release -p xcr-desktop
```

Credits for macOS is not released. `.github/workflows/ci.yml` compiles and tests the workspace on Linux, Windows and macOS. No executable is published for any system yet.

What the installers check before they install anything:

- The release's `desktop-update.manifest` matches the authentication key and the release key the installer pins (made at the key ceremony: `stkeights/credits` [`docs/KEY_CEREMONY.md`](https://github.com/stkeights/credits/blob/main/docs/KEY_CEREMONY.md)), is for the tag you asked for, and carries the download's SHA-256. The check is made by `xcr-release-verify` from an xcr-core release, which the installer downloads and checks against the SHA-256 it pins. There is no fallback to an unchecked checksum: an installer that doesn't pin a release key and a verifier installs nothing. `scripts/test-install-desktop.sh` (run by CI) shows an approved release installing and everything else refused.
- If the GitHub CLI is installed and signed in, the installer verifies the binary's build-provenance attestation. To make this check mandatory, pass `-RequireAttestation` (PowerShell, when you run a downloaded copy of the script) or set `XCR_REQUIRE_ATTESTATION=1` (shell).

The Windows installer puts `xcr-desktop.exe` and `xcr-cli.exe` in `%LOCALAPPDATA%\Programs\Credits`, adds that folder to your user PATH, adds Desktop and Start Menu shortcuts, and has `xcr:` payment links open in Credits (for you only, without administrator rights). On Linux the shell installer puts `xcr-desktop` and `xcr-cli` in `~/.local/bin`, and adds a desktop entry that puts Credits in the applications menu and opens `xcr:` payment links with it. Set `XCR_INSTALL_DIR` to use another folder than `~/.local/bin`. The shell installer tells you if that folder is not on your PATH. To leave payment links to whatever opens them now, pass `-NoLinks` (PowerShell) or set `XCR_OPEN_LINKS=0` (shell); see [Payment links](#payment-links).

To uninstall on Windows, run a downloaded copy of the installer with `-Uninstall` (close Credits first): it removes the app, `xcr-cli`, the shortcuts, the PATH entry and the link registration, and leaves your wallet in `%APPDATA%\Credits`. On Linux, delete `~/.local/bin/xcr-desktop`, `~/.local/bin/xcr-cli` (if the app put it there) and `~/.local/share/applications/xcr-credits.desktop`; your wallet stays in `~/.credits-desktop`.

The copies of the installers in `scripts/` carry no release tag. They need one from you (`-ReleaseTag <tag>` or `XCR_DESKTOP_TAG=<tag>`). Without a tag, `scripts\install-desktop.ps1` run from a checkout installs your own build of the source.

## Payment links

A payment request is an `xcr:` link: who to pay, and optionally how much and what for (`xcr:@coffee.xcr?chips=495&inv=ORDER-1001&memo=Flat+white`). Clicking one, for example **Open in Credits** on `https://xcr-credits.com/pay#…` or a link in an email, opens Credits Desktop on **Pay, Send** with the recipient, amount and note filled in, and a note that says it came from a link. Nothing is paid until you press **Review payment** and confirm the review, which shows the recipient the request names (an `@handle` or the full address), the amount, the fee and the note, with the same safeguards as a typed payment (first payment to someone, look-alike handles, the scam shield, a cancel window). Pasting the website's link (`https://xcr-credits.com/pay#…`) into **To** does the same.

- **Read strictly, like Credits Mobile and the website.** Accepted: `xcr:<recipient>` with at most one amount (`chips=`, `bits=` or `amount=`), one invoice reference (`inv=`) and one note (`memo=`), and the same request URL-encoded after `#` on `https://xcr-credits.com/pay`. A link with an unknown or repeated field, a broken part, a note with hidden or control characters or over 64 characters, a recipient Credits doesn't recognise, another website, or more than 8 KB is refused as a whole. A cash link (`xcr://claim#…`) is never opened from a link: anyone who sees a link can claim it first. A refused link opens Pay, Send with a sentence saying why and that nothing was filled in or paid; it never repeats the link.
- **Locked wallet.** A link that arrives while the wallet is locked, or before it is set up, waits and opens once you unlock. It opens the same way whichever password you use, including the duress PIN.
- **One window.** If Credits is already open, clicking a link hands it to the open window, which comes to the front, and the second start exits. On Windows, and on most Wayland desktops, the system may not let an app take the focus by itself: the window then flashes in the taskbar instead. The hand-off goes over a local socket only your account can reach (in `$XDG_RUNTIME_DIR` or `~/.credits-desktop/run` on Linux, `%LOCALAPPDATA%\Credits\run` on Windows), and carries only the request, never a cash link's secret.
- **Windows.** The installer registers the `xcr` URL protocol under `HKCU\Software\Classes\xcr`, with the command `"%LOCALAPPDATA%\Programs\Credits\xcr-desktop.exe" "%1"`. Browsers ask before they open an app from a link. `-NoLinks` removes Credits' registration, and so does `-Uninstall`; both leave another app's `xcr` registration alone.
- **Linux.** The installer writes `~/.local/share/applications/xcr-credits.desktop` (`MimeType=x-scheme-handler/xcr;`, `Exec="…/xcr-desktop" %u`) and makes it the handler with `xdg-mime default xcr-credits.desktop x-scheme-handler/xcr`. Packages can install [`packaging/linux/xcr-credits.desktop`](packaging/linux/xcr-credits.desktop), which runs `xcr-desktop` from the PATH.
- **macOS** doesn't open payment links yet.

To try it, with Credits installed:

```bash
# Linux
xdg-open 'xcr:@maya.xcr?chips=2500&memo=Lunch'
```

```powershell
# Windows
Start-Process 'xcr:@maya.xcr?chips=2500&memo=Lunch'
```

If you built Credits from source, run it with the link instead (`cargo run --release -p xcr-desktop -- 'xcr:@maya.xcr?chips=2500'`), or register your build by hand: on Linux, copy `packaging/linux/xcr-credits.desktop` to `~/.local/share/applications/` with `Exec` set to your build, then run the `xdg-mime` command above; on Windows, run `scripts\install-desktop.ps1` from the checkout.

## Command line tool

Every release includes `xcr-cli`, the Credits command line tool from [`stkeights/credits`](https://github.com/stkeights/credits). It is built in the same release run, from the same `Cargo.lock`, so it is exactly the xcr-core that the app uses. Open a new terminal after installing and run `xcr-cli` to list its commands, for example:

```bash
xcr-cli --version
xcr-cli balance --wallet my.wallet
xcr-cli release-verify desktop-update.manifest <file>
contrib/repro/check-builds.sh <tag> --release-files <folder with the downloads>   # the builders agree
```

Or rebuild it yourself with `contrib/repro/build.sh <tag>` ([docs/REPRODUCIBLE_BUILDS.md](docs/REPRODUCIBLE_BUILDS.md)).

Where it is and how it stays up to date:

| | Where | Updates |
|---|---|---|
| Windows | `%LOCALAPPDATA%\Programs\Credits\xcr-cli.exe`, on your user PATH | The app carries the tool inside `xcr-desktop.exe`, and the installer has it write the tool beside itself (`xcr-desktop.exe --install-cli`). After an update, the new app replaces it when it starts. |
| Linux | `~/.local/bin/xcr-cli`, beside `xcr-desktop` | As on Windows. |

Because the tool is inside the executable that the release manifest signs, the release authority's signatures and the app's update checks cover it too. There is nothing extra to sign or verify. (In the macOS build, coming soon, the tool is inside `Credits.app` at `Contents/MacOS/xcr-cli`.)

When it starts, the app only replaces the copy that it wrote last (it keeps that copy's SHA-256 in `bundled-cli.sha256` in its data folder); it never adds one by itself, so a copy of the app opened from your Downloads folder leaves nothing else there. If you installed `xcr-cli` another way into the same folder, for example with xcr-core's `install.sh`, the app and the installers leave it alone. To replace it with the app's copy, run `xcr-desktop --install-cli --replace`.

If you updated in the app from a release before the tool was included, run the new release's installer once, or run `xcr-desktop --install-cli` (on Windows, also add `%LOCALAPPDATA%\Programs\Credits` to your PATH, which the installer does for you). From then on, updates keep the tool current.

An everyday build from source carries no tool; build it with `cargo build --release --locked -p xcr-cli`. To build an app that carries it, as the release does, build `xcr-cli` first and set `XCR_DESKTOP_BUNDLED_CLI` to its path when you build `xcr-desktop`.

## Build from source

You need Rust 1.100.0 or later. On Linux, also install the GUI headers: `pkg-config libx11-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libxkbcommon-dev libwayland-dev libgl1-mesa-dev`.

```bash
# Run Credits Desktop
cargo run --release -p xcr-desktop

# Open on a particular screen (home, activity, pay, trade, grow, other-assets, together,
# split, ownership, mining, node, security, settings, advanced)
cargo run --release -p xcr-desktop -- --tab pay

# Print the version and build number
cargo run --release -p xcr-desktop -- --version

# Open a payment link (or hand it to the Credits window that is already open)
cargo run --release -p xcr-desktop -- 'xcr:@maya.xcr?chips=2500&memo=Lunch'
```

The app keeps its data in `%APPDATA%\Credits` on Windows, `~/Library/Application Support/Credits` on macOS and `~/.credits-desktop` on Linux.

## Develop

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Check dependencies for known vulnerabilities, banned crates, licences and unknown sources (deny.toml)
cargo deny check advisories bans licenses sources
```

`.github/workflows/ci.yml` runs these checks on Linux, Windows and macOS.

- **Dependency pins:** `crates/xcr-desktop/Cargo.toml` pins [`stkeights/credits-protocol`](https://github.com/stkeights/credits-protocol), [`stkeights/credits`](https://github.com/stkeights/credits) and [`stkeights/credits`](https://github.com/stkeights/credits) by commit `rev`. After you change a pin, run `cargo fetch` so that `Cargo.lock` follows.
- **Build number:** `BUILD_NUMBER` is the sequential desktop build. It is compiled into the version that the app shows, and the updater compares it with the build number of a release.

## Updates and security

- **You decide:** when you open the app (and every 30 minutes after), it checks for a newer release and, if there is one, shows **A new update is available.** with **Update now** and **Later**. It never installs an update without **Update now**. **Later** reminds you again once 24 hours have passed (the first time the app is open after that), or straight away if you click the update button in the top bar. (Updates that install themselves are for nodes, not this app.) **Settings → Updates → Download updates on their own** only decides whether the download starts before you answer.
- **Signed updates:** the app reads `desktop-update.manifest` (`XCR_UPDATE_V1`) and uses an update only if the manifest carries a valid classical signature and a valid quantum-safe signature from the release keys compiled into the app, its build number is higher than the app's own, it signs a build for the app's own OS and architecture, and the download's SHA-256 is the one that the manifest signs for that build. The app checks the downloaded file again immediately before it replaces itself.
- **Platforms:** one signed manifest carries a build for Windows (x86-64) and Linux (x86-64), so in-app updates reach both. On Windows the app renames its running `.exe` aside and writes the new one. On Linux it writes the new executable beside the old one and renames it into place. Each then restarts. Linux on ARM has no release build yet; build it from source. The macOS updater is built for when Credits for macOS ships: the update is a whole signed `Credits.app`, which the app unpacks beside the running one, checks with `codesign --verify --deep --strict`, and swaps in, so the bundle's code signature stays intact.
- **Independent updates:** a desktop release does not reset your data and does not need network-wide coordination. A manifest can name the network epoch by which the release must be installed; the app turns it into time (the network closes an epoch every 60 seconds) and shows "Required within 3 days", or a date when it is further off, beside the update, with the exact moment in its tooltip.
- **Secrets in memory:** seeds and recovery-phrase buffers are held in `ZeroizingSeed` and wiped when dropped.
- **Embedded node:** the app stops its background node with the node's authenticated local shutdown request (`xcr_wallet::cli_shutdown_daemon`).
- **Network transport:** downloads made through the system `curl` (updates, and the Bitcoin and Litecoin checks for atomic swaps) are restricted to HTTPS with TLS 1.2 or later. Other assets uses `rustls`. `deny.toml` bans OpenSSL from the dependency tree.
- **Audit posture & cryptography disclosure:** Credits Desktop has **not yet undergone an independent third-party security audit**; all core Credits cryptography (`xcr-crypto`, `xcr-bulletproofs`, `xcr-stark`, `xcr-ponc`) is hand-rolled, zero-third-party-dependency safe Rust verified against RFC/NIST CAVP test vectors and internal verification suites. Do not treat pre-audit builds as audited software, and report any security issue privately through [GitHub Security Advisories](https://github.com/stkeights/credits/security/advisories/new).

## Release

Release binaries are built in the locked reproducible environment (`contrib/repro/`, embedding dependency SBOMs via `cargo-auditable` for signed release executables), never ad-hoc on a developer machine, and the signing keys are never in CI. Today `.github/workflows/ci.yml` runs workspace verification, `cargo-deny`, and `scripts/test-install-desktop.sh`; dedicated `.github/workflows/release.yml` and `.github/workflows/reproducible.yml` pipelines will be enabled before the first post-launch `desktop-X.Y.N` release is cut.

1. Run `scripts\publish-desktop-release.ps1 -BumpBuild`. It adds one to `BUILD_NUMBER` and prints the next commands. Commit the change, push `main`, then push the tag `desktop-<major>.<minor>.<BUILD_NUMBER>`.
2. The release build checks that the tag matches `Cargo.toml` and `BUILD_NUMBER`, that the build number is higher than every published release, and that the app pins the real release keys. It builds the Windows and Linux binaries and `xcr-cli` from the tagged commit in the locked environment of `contrib/repro/`, so anyone can rebuild the same bytes ([docs/REPRODUCIBLE_BUILDS.md](docs/REPRODUCIBLE_BUILDS.md)), puts `xcr-cli` inside each executable (and checks that each one installs it), checks that signing added nothing but a signature, signs the Windows executable with the project's Authenticode certificate in Azure Artifact Signing, attests every file's build provenance, and stages a **draft** GitHub Release with them, `SHA256SUMS.txt` and the two installers fixed to that tag. Until signing is set up (`stkeights/credits` [`docs/RELEASE_AND_OPERATIONS.md`](https://github.com/stkeights/credits/blob/main/docs/RELEASE_AND_OPERATIONS.md), *Windows code signing*), the Windows executable is staged unsigned with a warning.
3. The holder of the pinned authentication key runs `scripts\publish-desktop-release.ps1 -ReleaseTag <tag> -Policy <xcrmsig1_...>`. Three keyholders each approve the manifest on their own offline machine and send one line back. The same script, with `-AuthorisationKeys` those three lines, publishes it. The steps are in `stkeights/credits` [KEY_CEREMONY.md](https://github.com/stkeights/credits/blob/main/docs/KEY_CEREMONY.md) §7. The script:
   1. downloads the draft's files and checks them against `SHA256SUMS.txt` and their build-provenance attestations, and then that a fault-tolerant quorum of independent builders (`K(N) = min(3, floor((N + 1) / 2))` over the `N` builders listed in `contrib/repro/builders/allowed_signers`) reproduced them (their signed `SHA256SUMS` on the `build-attestations` branch must agree with both apps, the Windows one compared without its Authenticode signature). It signs nothing otherwise;
   2. signs one `desktop-update.manifest` with an entry (address and SHA-256) for each of Windows and Linux (`xcr-cli release-sign --policy --artifact`, from xcr-core `main`), and, once the keyholders have signed it, verifies every file against it the way an installed app does (`xcr-cli release-verify --target`);
   3. attaches the manifest to the release and publishes it;
   4. publishes the release. It does not commit an executable, or a binaries branch, in this repository or in `xcr-core`.

To verify a downloaded binary yourself:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify <file> --repo stkeights/credits
xcr-cli release-verify desktop-update.manifest <file>
```

## Documentation

- [`docs/REPRODUCIBLE_BUILDS.md`](docs/REPRODUCIBLE_BUILDS.md): how to rebuild a release byte for byte, sign your result as a builder, and check a release.
- [`docs/DESIGN.md`](docs/DESIGN.md): the design system that the apps and websites share. The master copy is in [`stkeights/credits`](https://github.com/stkeights/credits/blob/main/docs/DESIGN.md).

## Related repositories

| Repository | Contents |
| :--- | :--- |
| [`stkeights/credits-protocol`](https://github.com/stkeights/credits-protocol) | Sealed consensus, cryptography, zero-knowledge, STARK, PoNC and wire-protocol rules crates |
| [`stkeights/credits`](https://github.com/stkeights/credits) | Runtime node library (`xcr-node`), command-line wallet (`xcr-cli`), wallet SDK (`xcr-sdk`), release verifier (`xcr-release`) and protocol specifications |
| [`stkeights/credits`](https://github.com/stkeights/credits) | Self-hosted headless merchant gateway (`xcr-gateway`): checkout, `HTTP 402` payment and reverse-proxy endpoints, metered streams, `/mcp` agent allowances and keyless transaction relay |
| [`stkeights/credits`](https://github.com/stkeights/credits) | Loopback browser wallet UI (`xcr-web-wallet`), `<xcr-micropass>` popup and standalone practice-chain sandbox |
| [`stkeights/credits`](https://github.com/stkeights/credits) | Keyless read-only public network explorer and `--snapshot` emitter (`xcr-explorer`) |
| [`stkeights/credits`](https://github.com/stkeights/credits) | Ownerless Solidity SHA-256 HTLC atomic-swap contract (`CreditAtomicSwap.sol`) |
| [`stkeights/credits`](https://github.com/stkeights/credits) | Unified zero-third-party-dependency 40-FPS terminal wallet, miner and server node (`xcr-console`), with `install.sh` and `install.ps1` installers |
| [`stkeights/credits`](https://github.com/stkeights/credits) | Phrase-stretched launch and keyholder ceremony tool (`xcr-keys`) |
| [`stkeights/credits`](https://github.com/stkeights/credits) | Shared design system (`xcr-ui`) and Bitcoin/Litecoin library (`xcr-multichain`) |
| [`stkeights/credits`](https://github.com/stkeights/credits) (this repository) | Credits Desktop (`xcr-desktop`) for Linux and Windows (post-launch; macOS later), and its signed update manifests |
| [`stkeights/credits`](https://github.com/stkeights/credits) | Shared phone engine (`xcr-mobile`) plus Android (`xcr-android`) and iOS (`xcr-ios`) workspaces, post-launch |
| [`stkeights/credits-websites`](https://github.com/stkeights/credits-websites) | The Credits websites (`xcr-credits.com`, `.org`, `.dev`, `.net`) and brand kit |

## Contributing

Pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md) and the project's [governance and release process](https://github.com/stkeights/credits/blob/main/docs/GOVERNANCE.md). Please report security issues privately through [GitHub Security Advisories](https://github.com/stkeights/credits/security/advisories/new).

## Licence

Licensed under **AGPL-3.0-only**. See [`LICENSE`](LICENSE) and [`LICENSING.md`](LICENSING.md). Use of the brand is governed by [`TRADEMARK.md`](TRADEMARK.md).
