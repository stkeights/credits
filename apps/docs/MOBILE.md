<p align="center"><img src="../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Credits mobile engine (`xcr-mobile`)

`crates/xcr-mobile` is the phone wallet shared by [`xcr-org/xcr-ios`](https://github.com/xcr-org/xcr-ios) and [`xcr-org/xcr-android`](https://github.com/xcr-org/xcr-android): the light client, the background controller and every touch screen. It holds, sends, receives and trades XCR and tokens on Credits, and signs everything on the phone. Like the rest of this workspace, it forbids `unsafe` code.

This document describes the code on `main`. Each app repository pins a `ui-X.Y.Z` tag in its `Cargo.toml`, so an app has the screens of the tag it pins.

## Screens

The app has a bottom bar with five labelled destinations ([`DESIGN.md`](DESIGN.md) §7 and §8). Deeper screens push over them with Back. The system Back gesture closes the scanner, then the review sheet, then the screen.

| Tab | What it holds |
|---|---|
| **Home** | The balance card (total, available and in vault, hide-balance eye) with Send, Receive, Swap and Scan. Incoming funds that can still be cancelled are shown separately as "On the way". A guardian's Silent SOS is a banner at the very top. Everything else that needs you is one list in one order of urgency: being offline; a window that closes (a co-pilot's request to cancel, a payment by someone you look after, a vault withdrawal that is unlocking); a cash trade waiting for your step; a date (backers voting to stop a pledge paid in stages that you back, a metered cheque that ends within the hour); backing up the recovery phrase; whatever can wait (a group entry to confirm or a share owed, cash links that expired unclaimed, a held payment to take back); then news (money on its way, a vault withdrawal that unlocked, practice coins). Three show in a card and See all lists the rest, each opening where it is done. Holdings priced at market, a row that opens Other assets, and recent activity grouped by day. |
| **Pay** | **Send:** XCR or any held token to a typed, pasted or scanned recipient; private (stealth) or public payments; `xcr:` payment links that fill in the amount and note; saved contacts and spending envelopes; a cancel window on public and `@handle` sends. **Receive:** a QR code and grouped address for a private address or the public Pocket; private payments are claimed automatically. **More ways to pay:** cash links with a PIN told separately (make one, claim one by paste or scan, see yours, take back an expired one; the network also returns unclaimed money by itself), metered cheques (write one with a ceiling, sign running-total readings, cancel; or open, check and cash one), limited keys (spending keys, and trading keys held to a price band you set), covered fees, pre-signed sends (sent from a date you choose, and cancelled by moving the payment lane past them), pay buttons and requests priced in a local currency. Pay also holds offline payments, the merchant tools (receipts, refunds, exchange reserves) and `@handle` registration. |
| **Trade** | **Swap:** best-price routing across liquidity pools and the limit order book, and bundles of several steps that settle together or not at all. **Orders:** the live order book and your open orders. **Other coins:** cross-chain atomic swaps with Bitcoin, Bitcoin Lightning, Ethereum, USDT (Ethereum), USDC (Base) and Litecoin. **Cash:** two-of-three peer-to-peer escrow with a seller bond. |
| **Grow** | Pool liquidity (a share of the 0.30% swap fee) and the 24-hour Safety Vault. |
| **You** | Together (held payments, group pledges paid all at once or in stages, splitting costs, burn receipts, polls); Ownership (deeds, endorsements, deposit filter); Family and recovery (Family Pockets, guardian keys, and the people you look after as their co-pilot: you see their held payments and can cancel one; and the people you guard for Silent SOS: their alerts come first, with what to do, and you add their packs here); Security (biometric unlock where the platform provides it, recovery phrase checkup, alerts, contacts, envelopes, duress PIN, and the scam shield: a large first payment to someone new leaves with a cancel window, and a co-pilot is told and, once registered on the network, can cancel it; and the estate seal: the inheritance key split into cards, any K of N open it, handed over one at a time, and an heir's side that brings K cards together and claims once the owner's Legacy plan allows it; and Silent SOS: when money leaves the decoy that the duress PIN opens, chosen guardians are told quietly and can cancel a forced vault withdrawal; it is set up with the passcode and the duress PIN, and holds the guardians, the courier that pays for the alarm, the alarm threshold and a test alarm); Offline and connectivity; Settings (appearance, network, licences); Advanced (proof that you own the wallet for an exchange, tax records, the public address). |
| **You › Together** | **Split:** groups that share costs with no server: start one or join from an invitation (copy or QR, scanned in any order when long), record a cost split evenly or by custom amounts, agree to your share, add the codes others send, see each person's balance and who pays whom, and settle what you owe in one all-or-nothing payment (each member settles their own share; core's Bundles have one payer). **Pledges in stages:** a group pledge paid out in 2 to 4 stages (percentages at days after the deadline, checked as every node checks them); backers holding more than half the pot can veto the stages not yet paid, and withdraw a veto until it passes. The network keeps no list of these, so the phone remembers the ones the wallet started, backed or looked up by ID, per wallet and network |
| **You › Security** | A security checkup as a calm list of what's in place and what's left (recovery phrase backed up, locked to this phone, strong wallet keys, biometric unlock, the scam shield with a co-pilot, a plan for your heirs), with a meter and words and no warnings, points or streaks; the duress PIN and Silent SOS are never steps in it, so the wallet the duress PIN opens shows the checkup of an ordinary wallet. Then the safeguards in three groups, each one tap deeper: everyday payments (scam shield and co-pilot, contacts and check words, budgets, alerts), savings and inheritance (Safety Vault, backup shares, Legacy plan, estate cards) and if someone forces you (duress PIN, Silent SOS). Then lock and the recovery phrase. |
| **Metal plate and damaged backups** | **Back up as a metal plate** (You › Security › Metal plate backup, or Home › Back up your phrase › Use a metal plate instead): the same secret as the 24 words, shown as the 11 rows of 44 three-digit groups that core formats, to stamp or engrave; up to 8 groups can be lost to damage. Shown only on request, never saved or copyable, wiped on leaving and on lock; checking three groups, each chosen from four, marks the backup as done. **Restore from a plate** (first run › I have a recovery phrase › Restore from a metal plate): the groups typed row by row, any group marked can't read, with a running count of how many more the plate can lose; a whole `xcrcentury1_` code can be pasted instead. It names the groups it filled in or put right and the wallet's address, then hands the 24 words to the normal restore. **Fix a damaged phrase** (the same screen › Some words are missing or hard to read): for each word, all of it, its start, its end or none; words that fit are offered to pick from. One missing word: the about 8 phrases that pass the checksum, with their addresses, wallets made by recent versions first. Two missing words (about 16,000 phrases) only with an address to compare, worked out on the phone with progress and Stop; no node is asked. Typed groups and words are wiped on Back, on leaving and on lock. Reading a plate with the camera is not built. |
| **Tax report** | You › Advanced › Tax report, or Home › Activity › Tax report. One UTC calendar year of XCR received, sent and paid in fees or other money out, valued in USD, EUR, AUD, GBP, NZD or CAD, with the gain or loss on what left worked out by first in, first out (the default) or average cost. Worked out on the phone from the encrypted history; nothing is sent. Prices: from this version on, the app writes down the network's reference price (when it is under an hour old) beside each new payment, in an encrypted price book per wallet and network under the wallet's data folder, so the duress PIN's decoy has its own; any payment can be given a price by hand or corrected, marked "Yours" on screen and `entered_by_you` in the spreadsheet; payments still without a price are listed first, including earlier years' buys whose cost counts this year, and every total says what it leaves out. Money held from before the app's records began is shown as having no known cost. Says plainly that it is a record, not tax advice, and that rules differ by country. **Copy as spreadsheet (CSV):** the year's payments with rate, value, rate source, cost basis, gain and method, column names matching the other-chain export, text defused against spreadsheet formulas and cash-link references never copied; the plain list of every year without prices is still there. Sharing chosen payments with a tax agent is not built. |
| **Pay › Offline payments › Outbox** | Signed payments waiting for a connection, in one list: this wallet's own payments signed to send later, and codes someone else gave this phone to pass on (scanned or pasted in Offline, Pass on; it moves none of your money). Each item says what it is, who it pays and how much, and where it stands: waiting (with when the next try is), sent (handed over by text or to a nearby phone), accepted by the network, or refused with the reason in plain words. When the phone reaches a working node it sends each waiting item once, checks first whether the network already has it (then it is marked done and not sent again), and after a failed try waits longer each time (2 minutes, 10 minutes, an hour); after 4 tries it stops, says so (also under Things that need you) and offers Try again and Remove. Payments received offline that are not handed in yet are listed too. The outbox is an encrypted file per wallet and network in the open wallet's folder, so the wallet the duress PIN opens has its own. Sending as text messages says how many messages it takes and that the gateway needs all of them, in any order. There is no radio or mesh networking: a code travels by camera, copy and paste, or text message. |

After an action, a short message says what happened, what happens next and when; a payment sent with a cancel window and a metered cheque just written offer Undo there. Every action that signs something opens a review sheet in plain language. You confirm by holding the button for 0.6 seconds; keyboard and screen-reader activation confirm at once. Wallets use the standard `XCRENC01` keystore and 24-word recovery phrase, the same as [Credits Desktop](https://github.com/xcr-org/xcr-desktop).

## Other assets

Other assets is an optional wallet for coins on their own chains, built on `crates/xcr-multichain`. It is off by default, and while it is off the app asks no server about these chains. You turn it on from the Other assets row on Home.

- **Assets:** BTC, LTC, ETH (Ethereum, Base, Arbitrum One), USDC (Ethereum, Base, Arbitrum One, Solana), USDT (Ethereum, Solana), SOL and XRP. Token contracts are fixed in the source and are never fetched.
- **Keys:** derived on the device from the wallet's master seed, so the same recovery phrase restores them. The settings can export a chain's keys to another wallet.
- **Networks:** the chains follow the Credits network in use. On the practice network the wallet uses Bitcoin Signet, Litecoin Testnet, the Sepolia networks, Solana Devnet and the XRP Ledger Testnet.
- **Servers:** balances and fees come from public servers by default. Turning the feature on tells those servers your addresses on these chains and where you connect from. You can set your own server for each chain in the settings.
- **Prices:** shown in AUD, USD, EUR, GBP, NZD or CAD, from Coinbase, CoinGecko or your own server, or not at all.
- **Sending:** each payment is priced first, then shown on a review card, and signed only as shown. Lightning invoices cannot be paid from this wallet.
- **Records:** the history is kept encrypted on the device and can be exported as a tax spreadsheet.

## Architecture

```
xcr-org/xcr-ui
  crates/xcr-ui          shared egui design system (desktop, iOS and Android)
  crates/xcr-mobile      light client, controller, touch screens, winit + wgpu runner,
                         rqrr QR decoder, licence audit and desktop preview
  crates/xcr-multichain  keys, signing and network access for Other assets

xcr-org/xcr-ios
  crates/xcr-ios         UIKit and Metal entry point, Keychain with Face ID and Touch ID,
                         AVFoundation camera, Info.plist, PrivacyInfo.xcprivacy, licences.txt

xcr-org/xcr-android
  crates/xcr-android     NativeActivity entry point with Vulkan or GLES, Android Keystore
                         over JNI, NDK camera, licences.txt
```

### Send safety

Recipients are parsed and private addresses resolved in `xcr-core` (`xcr_sdk::parse_recipient`, `xcr_sdk::resolve_stealth_target`). The send form refuses input that the SDK does not recognise before anything can be signed.

### Tests and screen snapshots

`cargo test` draws every screen at phone size in light and dark mode without a GPU (`every_screen_draws`). Reference PNG snapshots live in `crates/xcr-mobile/tests/snapshots/`. Comparing and refreshing them needs a GPU, so those tests are marked `ignored`:

```bash
# Compare against the reference snapshots
cargo test -p xcr-mobile --test screens screen_snapshots -- --ignored

# Refresh the reference snapshots
UPDATE_SNAPSHOTS=1 cargo test -p xcr-mobile --test screens screen_snapshots -- --ignored

# Write every screen, including the deeper ones, to XCR_SCREENS_DIR (default target/screens)
cargo test -p xcr-mobile --test screens render_all_screens -- --ignored
```

In PowerShell, set a variable first, for example `$env:UPDATE_SNAPSHOTS = "1"`.
