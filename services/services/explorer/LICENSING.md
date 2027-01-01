<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Licensing

Everything in this repository is free and open-source software, licensed under the
[Apache License, Version 2.0](LICENSE) (`Apache-2.0`).

- **Copyright & patent grants (Sections 2 & 3):** Anyone—including individuals, explorers,
  analytics operators, exchanges, and node operators—may use, copy, modify, integrate, and
  distribute the code in source or binary form under the terms of `Apache-2.0`, which includes an
  explicit patent licence with defensive termination against patent litigation.
- **Contributions (Section 5):** Unless you explicitly state otherwise, any contribution
  intentionally submitted for inclusion in this repository is licensed under `Apache-2.0`,
  without additional terms or a separate contributor licence agreement (CLA). Do not contribute
  code you didn't write unless its licence allows distribution under `Apache-2.0`.
- **Trademarks (Section 6):** `Apache-2.0` does not grant permission to use the project's
  trademarks, currency ticker, or visual marks. Use of the **Credits** and **XCR** names and the
  `∀` mark is governed by [TRADEMARK.md](TRADEMARK.md).

## Third-party code

`xcr-explorer` builds with **zero external crates.io dependencies** and **zero `xcr-wallet`
dependency** (`Cargo.lock` contains only `xcr-explorer`, `xcr-http-kit` from
[`stkeights/credits`](https://github.com/stkeights/credits), and the pinned read-only protocol
crates of [`stkeights/credits-protocol`](https://github.com/stkeights/credits-protocol) and
[`stkeights/credits`](https://github.com/stkeights/credits)).
