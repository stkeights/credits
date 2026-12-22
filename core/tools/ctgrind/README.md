# Credits (`XCR`) Valgrind `ctgrind` Constant-Time Taint Analysis (`tools/ctgrind/`)

Standalone Linux CI harness using Valgrind's memcheck taint-tracking client requests
(`VALGRIND_MAKE_MEM_UNDEFINED` / `VALGRIND_MAKE_MEM_DEFINED`) to detect secret-dependent branches
and secret-dependent memory lookups in `xcr-crypto`.

Whereas statistical timing tests (`crates/xcr-bench-fuzz/src/bin/ct_timing.rs`) provide empirical
evidence on noisy hardware, `ctgrind` tracks **bit-exact taint propagation** through every CPU
instruction emitted by LLVM for the target release binary.

Declared with its own `[workspace]` and a zero-dependency C shim (`csrc/ctgrind_shim.c`) so it
never enters `xcr-core/Cargo.lock` and requires zero crates.io dependencies.

## Audited Secret-Handling Targets (8)

| Target | Secret Input Poisoned | Mode in `run_ctgrind.sh` |
| :--- | :--- | :--- |
| `ct_eq_slice` | Both compared secret byte slices (equal & differing) | **Strict fail-closed (`--error-exitcode=1`)** |
| `chacha20poly1305_open` | 32-byte AEAD key (valid + forged tag paths) | **Strict fail-closed (`--error-exitcode=1`)** |
| `x25519` | 32-byte Curve25519 secret scalar (basepoint & ECDH) | **Strict fail-closed (`--error-exitcode=1`)** |
| `schnorr_sign` | 32-byte Ed25519/Schnorr secret scalar | **Strict fail-closed (`--error-exitcode=1`)** |
| `p256_public_key_from_secret` | 32-byte NIST P-256 secret scalar | **Strict fail-closed (`--error-exitcode=1`)** |
| `ml_kem_768_decaps` | Expanded ML-KEM-768 decapsulation key (valid + implicit-rejection tampered CT) | **Strict fail-closed (`--error-exitcode=1`)** |
| `slh_dsa_256s` | `SK.seed` (`sk[0..32]`, covering all secret WOTS+/FORS/XMSS leaf derivations) | **Strict fail-closed (`--error-exitcode=1`)** |
| `ml_dsa_65_sign` | Expanded ML-DSA-65 secret key + hedging randomness | **Inspection report** (see Fiat-Shamir-with-Aborts note below) |

### Note on FIPS 204 ML-DSA-65 (Fiat-Shamir with Aborts)

FIPS 204 ML-DSA signing uses rejection sampling: each attempt checks public norm bounds
(`||z||_inf < gamma1 - beta`, `||r0||_inf < gamma2 - beta`, `||ct0||_inf < gamma2`, `|h| <= omega`)
and retries with a fresh uniform masking vector `y` if an iteration aborts. Because the abort
decision is mathematically independent of the secret key (FIPS 204 §5.2) yet structurally derived
from `y + c*s1`, Valgrind's taint engine conservatively marks the rejection branch as tainted.
`run_ctgrind.sh` therefore enforces `--error-exitcode=1` on the 7 strictly branch-free targets and
emits a separate Valgrind trace report for `ml_dsa_65_sign` to audit that no non-rejection
arithmetic or memory-indexing leaks exist.

## Running on Linux (Ubuntu / Debian)

```bash
sudo apt-get update && sudo apt-get install -y valgrind build-essential
sh tools/ctgrind/run_ctgrind.sh
```

## Optional `crabgrind` Alternative

This harness uses a self-contained 20-line C shim (`csrc/ctgrind_shim.c`) compiled by `build.rs`
against `<valgrind/memcheck.h>` so `tools/ctgrind` maintains zero external crates. Developers who
prefer Rust bindings may alternatively swap `valgrind_ffi.rs` to call `crabgrind::memcheck::*`
in a local scratch checkout.

## Smoke Test on Windows / macOS (Without Valgrind)

```bash
cargo run --release --offline --manifest-path tools/ctgrind/Cargo.toml -- all
```
