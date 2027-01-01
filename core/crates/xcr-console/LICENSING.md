<p align="center"><img src="../../assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Licensing

Everything in this directory (`core/crates/xcr-console/` in [`stkeights/credits`](https://github.com/stkeights/credits)) is free and open-source software, licensed under the
[Apache License, Version 2.0](LICENSE) (`Apache-2.0`).

- **Copyright and patent grants (Sections 2 and 3):** Anyone, including individuals, wallets,
  exchanges, custodians, payment processors, hardware signers, and mobile or desktop app-store
  publishers, may use, copy, modify, integrate and distribute the code in source or binary form
  under the terms of `Apache-2.0`. The licence includes an explicit patent grant, which ends for
  anyone who brings patent litigation over the work.
- **Contributions (Section 5):** Unless you explicitly state otherwise, any contribution
  intentionally submitted for inclusion in this repository is licensed under `Apache-2.0`,
  without additional terms or a separate contributor licence agreement (CLA). Do not contribute
  code you didn't write unless its licence allows distribution under `Apache-2.0`.
- **Trademarks (Section 6):** `Apache-2.0` does not grant permission to use the project's
  trademarks, currency ticker, or visual marks. Use of the **Credits**, **Credits Console**, and
  **XCR** names and the `∀` mark is governed by [TRADEMARK.md](TRADEMARK.md).

## Third-party code

This workspace compiles with **zero third-party Rust crates**. `Cargo.lock` contains only
`Apache-2.0` packages:

- **6 console workspace crates:** `xcr-console-sys`, `xcr-console-render`, `xcr-console-node`,
  `xcr-console-wallet`, `xcr-console-ui`, and `xcr-console`.
- **14 pinned rules crates** from [`stkeights/credits-protocol`](https://github.com/stkeights/credits-protocol).
- **Runtime/wallet crates** from `core/crates/*` inside `stkeights/credits` (25 workspace crates in `core/Cargo.toml`, including the 6 console crates and `xcr-operator-keys`).

`unsafe_code = "forbid"` is enforced in 5 of the 6 console crates and isolated solely to
`xcr-console-sys` (Win32 `kernel32`/`user32` console/process/clipboard FFI and POSIX
`termios`/`poll`/`ioctl`/`sigaction`/`kill`).
