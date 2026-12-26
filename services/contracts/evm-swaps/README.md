# Credits EVM Atomic Swaps (`xcr-evm-swaps`)

Standalone Solidity atomic-swap contract ([`CreditAtomicSwap.sol`](CreditAtomicSwap.sol)) for trustless SHA-256 HTLC swaps between **Credits (`XCR`)** and ETH or ERC-20 tokens (USDC, USDT, WBTC) on Ethereum, Arbitrum, Optimism, and Base.

- **Immutable and ownerless:** Zero wrapped bridges, zero multisig custodians, and zero external Solidity dependencies.
- **Exact SHA-256 preimage compatibility:** Uses EVM precompile `0x02` (`sha256(abi.encodePacked(preimage))`) over a `bytes32` secret, matching Credits' native `HTLC` (`xcr-cli htlc-lock` / `htlc-claim`).
- **Pull-withdrawal griefing defense:** Direct push failures during `claim` or `refund` (e.g., USDC/USDT address blacklisting or reverting ETH receiver contracts) settle cleanly into `claimableTokens[token][beneficiary]` for withdrawal via `withdrawClaimable`.
- **Token, returndata-bomb, and callback safety:** Single reentrancy lock across all state-changing entrypoints, exact-amount receipt verification (rejecting fee-on-transfer and bonus tokens), bounded 32-byte inline-assembly returndata copies across `_tryPay`, `_safeTransfer`, `_safeTransferFrom`, and `_balanceOf` (preventing return-data and revert-data memory bombs on both `claim`/`refund` and `withdrawClaimable`), and support for non-returning ERC-20 tokens (USDT).

> **Audit status:** `CreditAtomicSwap.sol` is unaudited and undeployed until an independent third-party Solidity audit completes, and the project has deployed it on no chain. Review the expiry gap and finality rules in [`CreditAtomicSwap.sol`](CreditAtomicSwap.sol) and [`BITCOIN_ETHEREUM_XRP.md`](https://github.com/xcr-org/.github/blob/main/docs/BITCOIN_ETHEREUM_XRP.md) (§5) before use.

## Verification & Tests

### 1. Node.js / `@ethereumjs/vm` suite & deterministic bytecode check

Requires Node.js 20.19.0 or later:

```bash
npm ci --ignore-scripts --no-fund
npm test
npm run verify:bytecode
```

- `npm test` compiles `CreditAtomicSwap.sol` with pinned `solc 0.8.38` (`cancun`, optimizer `200`, warnings fail the build) and executes [`test/swap.test.js`](test/swap.test.js) against an in-process EVM (`@ethereumjs/vm`), covering SHA-256 preimage compatibility, expiry boundaries, Year 2106/3027 `uint64` timestamps, cross-chain `block.chainid` escrow-ID separation (Ethereum `1`, Arbitrum `42161`, Base `8453`), ERC-777/ETH reentrancy guards, return-data/revert-data bomb safety on `claim`/`refund`/`withdrawClaimable`/`lockErc20`, USDT void-return compatibility, and a 160-step randomized stateful solvency-conservation invariant loop.
- `npm run verify:bytecode` compiles `CreditAtomicSwap.sol` twice independently and verifies identical creation and deployed runtime bytecode SHA-256 digests and EIP-170 size compliance.

### 2. Standalone Foundry fuzz & stateful invariant suite

[`foundry.toml`](foundry.toml) pins `solc_version = "0.8.38"`, `evm_version = "cancun"`, `optimizer = true`, and `optimizer_runs = 200` with **zero external Solidity dependencies or git submodules** (`libs = []`):

```bash
forge build --sizes
forge test -vv
```

- [`test/foundry/CreditAtomicSwap.t.sol`](test/foundry/CreditAtomicSwap.t.sol) — Fuzzes `lockEth`, `lockErc20` (standard + USDT), `claim`, `refund`, cross-chain `vm.chainId` escrow-ID separation, `uint64` expiries in Years 2106 & 3027, parameter bounds, and return-data/revert-data bombs on `withdrawClaimable`.
- [`test/foundry/CreditAtomicSwap.invariant.t.sol`](test/foundry/CreditAtomicSwap.invariant.t.sol) — Stateful handler invariant suite enforcing `invariant_solvencyConservation()` (exact ETH, standard ERC-20, and USDT balance conservation across open escrows and `claimableTokens`) and `invariant_noDoubleSettlement()`.

### 3. Slither static analysis

CI runs Slither against `CreditAtomicSwap.sol` with pinned `solc 0.8.38` (`--fail-medium`):

```bash
solc-select install 0.8.38 && solc-select use 0.8.38
slither CreditAtomicSwap.sol \
  --solc-args "--optimize --optimize-runs 200 --evm-version cancun" \
  --exclude-informational \
  --exclude-optimization \
  --fail-medium
```

## Related repositories

- [`xcr-org/xcr-protocol`](https://github.com/xcr-org/xcr-protocol) — Sealed consensus, cryptography, zero-knowledge, STARK, PoNC and wire-protocol crates
- [`xcr-org/xcr-core`](https://github.com/xcr-org/xcr-core) — Runtime node (`xcr-node`), CLI wallet (`xcr-cli`), and wallet SDK (`xcr-sdk`)
- [`xcr-org/xcr-gateway`](https://github.com/xcr-org/xcr-gateway) — Headless merchant POS, HTTP 402, MCP, and payment-relay workspace
- [`xcr-org/xcr-web-wallet`](https://github.com/xcr-org/xcr-web-wallet) — Loopback browser wallet and standalone practice-chain UI
- [`xcr-org/xcr-explorer`](https://github.com/xcr-org/xcr-explorer) — Keyless public network explorer and snapshotter

## Licence

Licensed under **Apache-2.0**. See [`LICENSE`](LICENSE) and [`LICENSING.md`](LICENSING.md).
