# Credits (`XCR`) Coverage-Guided `cargo-fuzz` / `libFuzzer` Suite

Standalone coverage-guided fuzzing package for Credits (`XCR`), intentionally excluded from the
root `xcr-core` workspace (`exclude = ["fuzz"]`) so the shipping `xcr-core/Cargo.lock` maintains
**zero** third-party crates.

For zero-dependency deterministic offline fuzzing inside CI (`cargo test --offline -p xcr-bench-fuzz`),
see `../crates/xcr-bench-fuzz/`.

## Fuzz Targets (20)

| Target | Attack Surface Exercised |
| :--- | :--- |
| `fuzz_rpc` | `NodeRpcRequest::decode`, `NodeRpcResponse::decode`, `try_encode` up to max PQ size, `InspectResult` (`C-17`), `error_clamped` |
| `fuzz_p2p` | `P2pMessage::decode`, `SyncItem::decode_framed`, `try_encode`, `GossipStealthOutputV3`, `GossipHolderSignal`, `ConsensusTxOp` |
| `fuzz_xq02_reassembly` | `XQ02` / `XQF2` / `XQF3` framing, `parse_fragment`, `verify_authenticated_fragment`, `FragReplayWindow`, `PreauthByteCount`, bounded `XQF2`/`XQF3` reassembler state machine, and `RadioReassembler` |
| `fuzz_lz77` | `decompress_lz77` decompression bombs, `16x` expansion ratio guard, and round-trip integrity |
| `fuzz_btc_genesis` | `BitcoinGenesisChainProof::from_bytes`, `verify_mainnet_genesis_chain`, `verify_devnet_rehearsal_genesis_chain`, and `genesis_chain_candidate_from_headers_reply` |
| `fuzz_wal_raid6` | `WalEngine::from_replayed_wal_bytes`, `XCRWAL02` frame decoding, `WalChunkReassembler`, `XCRSCRB2` RAID-6 dual-sector healing, `XCRPGRD2`, `XBN2`, and snapshot/epoch envelopes |
| `fuzz_bulletproof` | `BulletproofRange64::from_bytes` + `verify`, `PedersenCommitment`, `EdwardsPoint`, and `Scalar` canonical decoding |
| `fuzz_stark_circuits` | `ProofEnvelope`, `StarkProof`, `AggregatedProof`, `EpochCommitteeTransitionProof`, `PoolTx`, `CleanSet`, `PoolInnocence`, `HolderSignalProof`, `PqSolvencyProofV3`, and `verify_zk_fold_batch_stark` (`ZkFoldBatchStatement`) |
| `fuzz_credscript` | `CredScript::from_bytes`, `CredScript::from_uri`, `analyze_script`, `decode_witness_stack`, and `evaluate` / `evaluate_with_covenant` / `evaluate_payouts_with_context` with hostile witnesses |
| `fuzz_stealth_keystore` | `StealthOutput`, `StealthClaim` + `verify_stealth_claim`, `StealthMetaAddress`, `XCRENC06`/`XCRSEED1` keystores, `custody_codecs` sidecars (`XCRSUBS2`, `XCRHIST2`, `XCRCOPL2`, `XCRRPIN1`, `XCRABND1`, `XCRSPND1`, `xcrcash1_`, `xcrestate1_`, `xcrsos1_`, `xcrown1_`), pairing V2 (`xcrpair2:` / `xcrpaired2:`), and `SponsoredFeeVoucherWire` (`xcrsponsor1:`) |
| `fuzz_p256_webauthn` | `P256Point::from_sec1_bytes`, `validate_public_key`, strict ASN.1 `der_to_raw_rs`, `normalize_low_s`, `p256_public_key_from_secret`, `verify_low_s`, `verify_prehash_low_s`, and `verify_webauthn_p256_strict` (RFC 8259 JSON + authenticatorData + ECDSA) |
| `fuzz_pe_release_wire` | `pe_build_hash::unsigned_form` & `build_hash` PE Authenticode parser, `NodeReleaseManifest`, `DesktopUpdateManifest`, `ReleaseArchiveManifest`, `ReleasePolicyRotation`, `ReleaseAuthorityCheckpoint`, and `ReleaseAuthorityChain` |
| `fuzz_m31_stark` | Suite `0x03` Mersenne-31 `StarkProofM31` + `verify_m31` / `verify_m31_envelope`, `CommitteeQuorumChunkStatement` / `CommitteeQuorumChunkProof` + `verify_committee_quorum_chunk*`, `RpoXmss` / `RpoXmssHypertree`, and `verify_384` / `verify_rpo` |
| `fuzz_pool_exit_migration` | `EmergencyExitProof` + `verify_emergency_exit` / `verify_rpo_sunset_ask_auth`, `EraMigrationRevivalStatement` / `Proof` + `verify_era_migration_revival*`, `LegacySweep`, `CleanOriginProof`, `CleanSetDelta`, `InnocentPayment`, and `PqSolvencyProof` |
| `fuzz_kv_store_envelopes` | `disk_formats::kv_store` (`KvManifest`, `KvBloomFilter`, `KvSstTrailer`, `KvSstV2Trailer`, KV WAL replay, SST footer/index/lookup, `DiskSnapshot*`) and `disk_formats::node_envelopes` (seal chain, snapshot, epoch state, stealth/bridge/guard/vote journals, anchors) |
| `fuzz_discovery_alt_wire` | `discovery_wire` (Mainline DHT KRPC bencode, `XDR1` routers, `XCL1`/`XCL2` LAN rendezvous, hole-punch plans/probes), `alt_wire` (`TransportLocator`, `XAL1`, `XRF1`, KISS, `XDTN`, `XLB1`), and `shred::Shred` + `verify_shred` |
| `fuzz_bft_seal` | `SealHeader` (incl. `XCRR`), `SealProposal`, `SealVote` (base + extended prevote/precommit), `SealCertificate`, `PolkaCertificate`, `HandoverVote` / `HandoverCertificate`, `VoteBatch` / `InclusionProof` / `QuorumCertificate`, and `DagVertex` / `CommittedDagWave` |
| `fuzz_contracts_all` | `AtomicOpBundle`, `ConsensusTx`, `EncryptedEnvelope`, `DigitalCheque`, `MeteredCheque`, `AtomicSwapOffer`, `LimitedKeyGrant`, `gateway_interop`, `mnemonic`, `multipart_qr`, `payment_uri`, `reward_policy`, `sealed_blobs`, `shamir_codec`, `unified_address`, and `watch_uri` |
| `fuzz_state_transition_payloads` | `decode_atomic_bundle_payload`, `decode_contract_op`, `decode_authenticated_extension_proof`, `decode_extension_batch_payload`, `decode_escape_reg_sig_with_pop`, `PoolSpend::decode`, `decode_archive_inclusion_proof`, `decode_multisig_escape_shares`, `decode_da_2d_cell_samples`, and pool exit/revival payloads |
| `fuzz_custody_omr_codecs` | `omr` (`PvwClueKey`, `DetectionKey`, `OmrClue`, `OmrDigest`), `custody_codecs` (sidecars, segment logs, social recovery, ownership proofs, pairing V2), `xpsbt`, `bech32m`, and `multichain_hd` (`base58_decode*`, segwit, Solana/XRPL parsers, sealed multichain records) |

## Prerequisites

`cargo-fuzz` requires a nightly Rust toolchain with LLVM libFuzzer support (Linux or macOS
recommended for full ASan/MSan/UBSan + `-jobs` scaling):

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
```

## Quick Smoke Run (All 20 Targets, 60 Seconds Each)

Run from `xcr-core/`:

```bash
for target in \
  fuzz_rpc \
  fuzz_p2p \
  fuzz_xq02_reassembly \
  fuzz_lz77 \
  fuzz_btc_genesis \
  fuzz_wal_raid6 \
  fuzz_bulletproof \
  fuzz_stark_circuits \
  fuzz_credscript \
  fuzz_stealth_keystore \
  fuzz_p256_webauthn \
  fuzz_pe_release_wire \
  fuzz_m31_stark \
  fuzz_pool_exit_migration \
  fuzz_kv_store_envelopes \
  fuzz_discovery_alt_wire \
  fuzz_bft_seal \
  fuzz_contracts_all \
  fuzz_state_transition_payloads \
  fuzz_custody_omr_codecs; do
  cargo +nightly fuzz run "$target" -- -max_total_time=60 -max_len=65536 -rss_limit_mb=4096
done
```

## 72-Hour Continuous Pre-Launch Campaign (`259,200` Seconds)

Allocate dedicated CPU cores per target across a 72-hour continuous campaign with AddressSanitizer
and corpus minimization:

```bash
# Run each target in parallel (2 workers per target across 40 cores, 72h = 259200s):
mkdir -p fuzz/logs fuzz/corpus
for target in \
  fuzz_rpc \
  fuzz_p2p \
  fuzz_xq02_reassembly \
  fuzz_lz77 \
  fuzz_btc_genesis \
  fuzz_wal_raid6 \
  fuzz_bulletproof \
  fuzz_stark_circuits \
  fuzz_credscript \
  fuzz_stealth_keystore \
  fuzz_p256_webauthn \
  fuzz_pe_release_wire \
  fuzz_m31_stark \
  fuzz_pool_exit_migration \
  fuzz_kv_store_envelopes \
  fuzz_discovery_alt_wire \
  fuzz_bft_seal \
  fuzz_contracts_all \
  fuzz_state_transition_payloads \
  fuzz_custody_omr_codecs; do
  cargo +nightly fuzz run "$target" "fuzz/corpus/$target" \
    --sanitizer=address \
    -- \
    -jobs=2 \
    -workers=2 \
    -max_total_time=259200 \
    -max_len=131072 \
    -timeout=25 \
    -rss_limit_mb=4096 \
    -print_final_stats=1 \
    >"fuzz/logs/${target}.log" 2>&1 &
done
wait
```

## Corpus Minimization & Crash Triage

```bash
# Minimize corpus after a campaign:
cargo +nightly fuzz cmin fuzz_rpc

# Reproduce a saved crash artifact deterministically:
cargo +nightly fuzz run fuzz_rpc fuzz/artifacts/fuzz_rpc/crash-<hash>
```

Any crash, panic, OOM, or sanitizer finding MUST be minimized and added as a permanent deterministic
regression test in `../crates/xcr-bench-fuzz/src/` before Mainnet launch.
