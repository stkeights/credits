# What this repository runs

The testing standard — claims ledger, wiring, network, attack, and long-horizon layers — lives with the protocol notes in [xcr-core `docs/TESTING.md`](https://github.com/xcr-org/xcr-core/blob/main/docs/TESTING.md).

GitHub Actions reads workflows only from `.github/workflows` at the root of this repository. The files under `core/.github` are not runs.

`.github/workflows/protocol.yml` is layers 1 and 2 on every push to `main`: the claims ledger (`cargo test -p xcr-claims`), then the `core/` workspace except `xcr-testnet`, `xcr-sim`, and `xcr-bench-fuzz`. The protocol crates come from the pinned `xcr-protocol` revision. Wiring tests are the node and executor tests inside that `core/` run.

Layers 3–5 run from `.github/workflows/nightly.yml` (16:00 UTC daily, which is 02:00 Australia/Brisbane on the following calendar day, and on demand):

| Layer | Every push to `main` | Nightly | Before a release |
| :--- | :---: | :---: | :---: |
| 1. Claims ledger | Yes, `protocol.yml` | Not scheduled | Yes, the same job |
| 2. Crate tests and wiring | Yes, `protocol.yml` | Not scheduled | Yes, the same job |
| 3. Network tests | | Yes, `nightly.yml` | Yes, `nightly.yml`; chaos soak manual |
| 4. Attack tests and fuzzing | | Yes, `nightly.yml` | Yes, `nightly.yml`; chaos soak manual |
| 5. Long-horizon simulations | | Yes, `nightly.yml` | Yes, `nightly.yml` |

Job `network` is the launch set (`cargo test -p xcr-testnet --test network -- --test-threads=1`, without `--ignored`). Job `differential` is `cargo test` in `core/tools/differential` (that workspace uses crates.io). Job `sim` is `cargo test -p xcr-sim`. The chaos soak stays manual (`.github/workflows/chaos-launch-soak.yml`). A `v*` tag builds the console (`.github/workflows/build.yml`).
