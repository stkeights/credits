# Credits EVM Atomic Swaps (`xcr-evm-swaps`)

Standalone Solidity atomic-swap contract ([`CreditAtomicSwap.sol`](CreditAtomicSwap.sol)) for trustless SHA-256 HTLC swaps between **Credits (`XCR`)** and ETH or ERC-20 tokens (USDC, USDT, WBTC) on Ethereum, Arbitrum, Optimism, and Base.

- **Immutable and ownerless:** Zero wrapped bridges, zero multisig custodians, and zero external Solidity dependencies.
- **Exact SHA-256 preimage compatibility:** Uses EVM precompile `0x02` (`sha256(abi.encodePacked(preimage))`) over a `bytes32` secret, matching Credits' native `HTLC` (`xcr-cli htlc-lock` / `htlc-claim`).
- **Pull-withdrawal griefing defense:** Direct push failures during `claim` or `refund` (e.g., USDC/USDT address blacklisting or reverting ETH receiver contracts) settle cleanly into `claimableTokens[token][beneficiary]` for withdrawal via `withdrawClaimable`.
- **Token and callback safety:** Single reentrancy lock across all state-changing entrypoints, exact-amount receipt verification (rejecting fee-on-transfer and bonus tokens), and support for non-returning ERC-20 tokens (USDT).

> **Audit status:** `CreditAtomicSwap.sol` has not yet undergone an independent third-party audit, and the project has deployed it on no chain. Review the expiry gap and finality rules in [`CreditAtomicSwap.sol`](CreditAtomicSwap.sol) and [`BITCOIN_ETHEREUM_XRP.md`](https://github.com/xcr-org/.github/blob/main/docs/BITCOIN_ETHEREUM_XRP.md) (§5) before use.

## Test

Requires Node.js 20.19 or later:

```bash
npm ci --ignore-scripts
npm test
```

`npm test` compiles `CreditAtomicSwap.sol` with pinned `solc 0.8.38` (`cancun`, warnings fail the build) and executes [`test/swap.test.js`](test/swap.test.js) against an in-process EVM (`@ethereumjs/vm`).

## Related repositories

- [`xcr-org/xcr-protocol`](https://github.com/xcr-org/xcr-protocol) — Sealed consensus, cryptography, zero-knowledge, STARK, PoNC and wire-protocol crates
- [`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core) — Runtime node (`xcr-node`), CLI wallet (`xcr-cli`), and wallet SDK (`xcr-sdk`)
- [`xcr-org/xcr-gateway`](https://github.com/xcr-org/xcr-gateway) — Headless merchant POS, HTTP 402, MCP, and payment-relay workspace
- [`xcr-org/xcr-web-wallet`](https://github.com/xcr-org/xcr-web-wallet) — Loopback browser wallet and standalone practice-chain UI
- [`xcr-org/xcr-explorer`](https://github.com/xcr-org/xcr-explorer) — Keyless public network explorer and snapshotter

## Licence

Licensed under **Apache-2.0**. See [`LICENSE`](LICENSE) and [`LICENSING.md`](LICENSING.md).
