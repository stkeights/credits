# xcr-keys (`xcr-operator-keys`)

Located at `core/crates/xcr-keys/` in [`stkeights/credits`](https://github.com/stkeights/credits) — turns one phrase you remember into a Credits operator key (`crates/xcr-operator-keys`, providing `xcr-operator-keys` plus a `xcr-keys` compatibility alias, with zero third-party Rust crates and `unsafe_code = "forbid"`).

The phrase is the only secret. The tool hashes it with SHA-512 and stretches those 64 bytes with Argon2id. Type the phrase. Typing the hash instead hashes it a second time and builds a different key. The hash does not make a short word harder to guess.

Typing the phrase again rebuilds the same key. There is no 24-word list to keep.

A single short word or repeated pattern is refused, because it can be guessed. Use a phrase of at least four distinct words (at least four words of 3+ characters and at least 16 characters in total), or one made-up word of 20 characters or more, with at least 6 distinct characters and no control, hidden, or combining characters.

Anyone who knows the phrase can rebuild the key. The tool does not write a wallet.

## Build

`crates/xcr-operator-keys/Cargo.toml` builds inside the `core/` workspace against [`stkeights/credits-protocol`](https://github.com/stkeights/credits-protocol).

```bash
cargo build --manifest-path core/Cargo.toml --release -p xcr-operator-keys
```

## Launch key

```
xcr-operator-keys launch-key
```

It prints both public halves of the launch key on separate lines:

```
Classical public key: <64 hex characters>
Post-quantum public key: <66 hex characters starting with 04>
```

The first value is the Curve25519 public half. Copy it into `OFFICIAL_RELEASE_CLASSICAL_PUBKEY_HEX`. The second is the quantum-safe public half of the same phrase. Copy it into `OFFICIAL_RELEASE_AUTHORITY_KEY_HEX`. Nothing is written to a file. Typing the phrase again prints the same lines.

`--password-stdin` reads the phrase from one line, for a script. The phrase is never a command-line argument.

## A keyholder's key

Sam runs this once, from the same phrase as the launch key, and sends the line it prints:

```
xcr-operator-keys enroll-key
```

```
Public key : <66 hex characters starting with 04>
```

That public key is a different key from the launch key. The keyholder turns the network off and runs:

```
xcr-operator-keys authentication-key --public-key <those 66 hex characters>
```

Pasting the launch key stops the command. Their own phrase plus that public key prints one line:

```
Authentication key : <66 hex characters starting with 04>
```

They send that line back. It is the authentication key that goes into the release key. Typing their phrase again rebuilds it. Nothing is written to a file.

## Security & Audit Posture

- **Zero third-party dependencies:** `xcr-keys` has zero `crates.io` dependencies (enforced in CI by `cargo deny check` and a `Cargo.lock` source gate) and enforces `#![forbid(unsafe_code)]` across its library and CLI binaries.
- **First-party zero-dependency cryptography:** Key derivation and signing primitives (SHA-512, Argon2id, Ed25519, Curve25519, and post-quantum release authority keys) are implemented in Credits' first-party zero-dependency `xcr-protocol` / `xcr-crypto` crates. Formal third-party cryptographic and implementation security audits are scheduled prior to Mainnet Genesis (`2027-01-01T00:00:00Z`).
- **Reporting vulnerabilities (`SECURITY.md`):** Do not open public issues for security vulnerabilities. Report vulnerabilities privately via [GitHub Security Advisories](https://github.com/stkeights/credits/security/advisories/new) following the Credits `SECURITY.md` disclosure policy in [`SECURITY.md`](../../../SECURITY.md).

## Licence

Source code is licensed under [`AGPL-3.0-only`](LICENSE) (see [`LICENSING.md`](LICENSING.md)). Use of the **Credits** and **XCR** names and the `∀` mark is governed by [`TRADEMARK.md`](TRADEMARK.md).
