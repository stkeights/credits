# Licensing

Everything in this repository is free and open-source software, licensed under the
[Apache License, Version 2.0](LICENSE) (`Apache-2.0`).

- **Copyright & patent grants (Sections 2 & 3):** Anyone—including individuals, wallets,
  exchanges, custodians, payment processors, and liquidity venues—may use, copy, modify,
  integrate, deploy, and distribute the code in source or bytecode form under the terms of
  `Apache-2.0`, which includes an explicit patent licence with defensive termination against
  patent litigation.
- **Contributions (Section 5):** Unless you explicitly state otherwise, any contribution
  intentionally submitted for inclusion in this repository is licensed under `Apache-2.0`,
  without additional terms or a separate contributor licence agreement (CLA). Do not contribute
  code you didn't write unless its licence allows distribution under `Apache-2.0`.
- **Trademarks (Section 6):** `Apache-2.0` does not grant permission to use the project's
  trademarks, currency ticker, or visual marks (**Credits**, **XCR**, and the `∀` mark).

## Third-party code

`CreditAtomicSwap.sol` has zero external Solidity dependencies. The Node.js packages pinned in
`package-lock.json` (`solc`, `@ethereumjs/*`, and `@noble/hashes`) are used solely as local/CI
development tooling to compile and test `CreditAtomicSwap.sol` in an in-process EVM; nothing
shipped or deployed links against or distributes them.
