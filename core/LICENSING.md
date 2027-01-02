<p align="center"><img src="assets/brand/doc-banner.jpg" alt="Credits (XCR) — shield mark over vertical ∀ cryptographic and mathematical streams" width="100%" /></p>

# Licensing

Everything in this repository is free and open-source software, licensed under the
[GNU Affero General Public License, Version 3.0](LICENSE) (`AGPL-3.0-only`), together with the
Additional Permission under GNU AGPL version 3 section 7 set out in [LICENSE](LICENSE).

- **Copyleft and Section 7 Additional Permission:** Use, modification, and distribution are
  governed by `AGPL-3.0-only`, with the Section 7 Additional Permission in [LICENSE](LICENSE)
  granting optional MIT or Apache-2.0 terms solely for: (1) standalone cryptographic primitives
  for global security, (2) wallets, hardware signers, and client SDKs for Credits (XCR),
  (3) App Store and Google Play Store distribution of such wallets/clients, (4) Credits (XCR)
  exchange, merchant, and payment integration, and (5) unmodified RPC, explorer, indexer, and
  node infrastructure connecting to official Credits (XCR) mainnet (`xcr-mainnet-2027`),
  testnets, or devnets.
- **Contributions:** Unless you explicitly state otherwise, any contribution intentionally
  submitted for inclusion in this repository is licensed under `AGPL-3.0-only` together with
  the Section 7 Additional Permission in [LICENSE](LICENSE), without additional terms or a
  separate contributor licence agreement (CLA).
- **Trademarks:** Neither `AGPL-3.0-only` nor the Section 7 Additional Permission grants
  permission to use the project's trademarks, currency ticker, or visual marks. Use of the
  **Credits** and **XCR** names and the `∀` mark is governed by [TRADEMARK.md](TRADEMARK.md).

## Third-party code

This core repository builds with zero external Rust crates (`Cargo.lock` contains only the 25
workspace crates and the 14 protocol crates under `core/protocol/`).
Reference files and test vectors copied from other projects keep their own licences, as noted
beside them (for example Wycheproof and RPO reference files).
The brand-asset renderer in `assets/brand/render` is a separate workspace that uses the
third-party `resvg` crate; it is not part of the Credits build. Third-party UI and platform
libraries used by Credits Desktop and Credits Mobile are documented in their bundled
`assets/licences.txt` notices.
