<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Licensing

Everything in this repository is free and open-source software, licensed under the
[Apache License, Version 2.0](LICENSE) (`Apache-2.0`).

- **Copyright & patent grants (Sections 2 & 3):** Anyone—including individuals, wallets,
  exchanges, custodians, payment processors, hardware signers, and mobile or desktop app-store
  publishers—may use, copy, modify, integrate, and distribute the code in source or binary form
  under the terms of `Apache-2.0`, which includes an explicit patent licence with defensive
  termination against patent litigation.
- **Contributions (Section 5):** Unless you explicitly state otherwise, any contribution
  intentionally submitted for inclusion in this repository is licensed under `Apache-2.0`,
  without additional terms or a separate contributor licence agreement (CLA). Do not contribute
  code you didn't write unless its licence allows distribution under `Apache-2.0`.
- **Trademarks (Section 6):** `Apache-2.0` does not grant permission to use the project's
  trademarks, currency ticker, or visual marks. Use of the **Credits** and **XCR** names and the
  `∀` mark is governed by [TRADEMARK.md](TRADEMARK.md).

## Third-party code

Unlike the zero-dependency rules and node repositories (`xcr-protocol` and `xcr-core`), Credits
Desktop links permissively licensed Rust UI, windowing, GPU, and TLS crates (including
`eframe`/`egui`, `wgpu`, `winit`, `rustls`, `arboard`, and `uds_windows`) alongside
[`stkeights/credits-protocol`](https://github.com/stkeights/credits-protocol),
[`stkeights/credits`](https://github.com/stkeights/credits), and
[`stkeights/credits`](https://github.com/stkeights/credits). Exact crate versions and hashes are pinned
in `Cargo.lock` and checked by `cargo deny` (`deny.toml`), which bans OpenSSL and non-permissive
licences. Third-party notices for the shared UI and mobile crates are maintained in
[`stkeights/credits`](https://github.com/stkeights/credits) (`crates/xcr-mobile/assets/licences.txt`),
[`stkeights/credits`](https://github.com/stkeights/credits), and
[`stkeights/credits`](https://github.com/stkeights/credits).
