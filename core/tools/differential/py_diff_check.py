#!/usr/bin/env python3
## ============================================================================================== ##
##                          ..::-----::..                                                         ##
##                    ..::--=============--::..                     CREDITS (XCR)                 ##
##              ..::--=========================--::..               ----------------------------- ##
##        ..::--=====================================--::..         PEOPLE * PROGRESS * SECURITY  ##
##  ..::--==================-------------==================--::..                                 ##
## :==================-------------------------==================:  INTEGRITY                     ##
## :==============---------------------------------==============:  INNOVATION                    ##
## :==========-----------------------------------------==========:  OPPORTUNITY FOR ALL           ##
## :=========--------###---------------------###--------=========:                                ##
## :=========-------#####-------------------#####-------=========:  SPDX-License-Identifier:      ##
## :=========--------#####-----------------#####--------=========:  AGPL-3.0-only                 ##
## :=================#####=================#####=================:  Copyright (c) 2026 Credits    ##
## :---------======###############################======---------:                                ##
## :---------======###############################======---------:  ----------------------------- ##
## :---------=======+++++#####+++++++++#####+++++=======---------:  nllv jpap lqxn dwdn uhlr xbci ##
## :---------=============#####=======#####=============---------:  rbcv sxal cupc inxn zczz wjjy ##
##  :---------========#########################========---------:   zlpn jdzq tmkj ggpe rxjt bwoe ##
##  :---------=========#######################=========---------:   lnlk qsyw sbyw jrpd verh sjhs ##
##  :----------=============######+######=============----------:   xgdo xgfu                     ##
##   :----------=============###########=============----------:    ----------------------------- ##
##    :----------=============#########=============----------:                                   ##
##     :-----------============#######============-----------:       VALORES * CONNEXIO * AUCTIO  ##
##      :-----------============#####============-----------:                                     ##
##        :-----------===========###===========-----------:                                       ##
##         :------------==========#==========------------:                                        ##
##           :-------------===============-------------:                                          ##
##             ::---------------=====---------------::                                            ##
##                ::-------------------------------::                                             ##
##                   ::-------------------------::                                                ##
##                       :::---------------:::                                                    ##
##                            :::::::::::                                                         ##
## ============================================================================================== ##
"""Standalone Python 3.12 + OpenSSL (`cryptography`) differential verifier for `xcr-crypto`.

Cross-checks `xcr-crypto` primitives against Python's OpenSSL-backed `cryptography` library:
  - SHA-256, SHA-512, SHA3-256, SHA3-512, SHAKE256
  - HMAC-SHA256, HMAC-SHA512, HMAC-SHA3-512
  - HKDF-SHA256
  - ChaCha20-Poly1305 (AEAD seal/open + Wycheproof)
  - X25519 (RFC 7748 + Wycheproof)
  - NIST P-256 (`secp256r1`) ECDSA, low-S normalization, strict ASN.1 DER, SEC1, and WebAuthn

Modes:
  1. Standalone (default): verifies `xcr-crypto`'s NIST CAVP + C2SP Wycheproof vector files in
     `xcr-protocol` AND `xcr-crypto`'s pinned RFC/FIPS/P-256 unit-test vectors against OpenSSL.
  2. Live Rust bridge (`--rust-bin <path>` or `XCR_DIFF_BIN`): additionally drives the compiled
     `xcr-differential --py-bridge` binary with randomized OpenSSL inputs and live OpenSSL-signed
     P-256 ECDSA DER & WebAuthn assertions to prove byte-for-byte agreement with `xcr-crypto`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac as std_hmac
import json
import os
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, hmac as crypto_hmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_HALF_ORDER = (P256_ORDER - 1) // 2


class Report:
    def __init__(self) -> None:
        self.checks = 0
        self.failures: list[str] = []

    def eq(self, label: str, got: Any, want: Any) -> None:
        self.checks += 1
        if got != want and len(self.failures) < 50:
            self.failures.append(f"{label}: got {got!r} != want {want!r}")

    def ok(self, label: str, cond: bool, detail: str = "") -> None:
        self.checks += 1
        if not cond and len(self.failures) < 50:
            msg = f"{label}: assertion failed"
            if detail:
                msg += f" ({detail})"
            self.failures.append(msg)


def resolve_vectors_dir(override: str | None) -> Path:
    script_dir = Path(__file__).resolve().parent
    searched: list[Path] = []

    candidates: list[Path] = []
    env_dir = override or os.environ.get("XCR_PROTOCOL_DIR", "").strip()
    if env_dir:
        base = Path(env_dir)
        candidates.extend(
            [
                base / "crates" / "crypto" / "xcr-crypto" / "tests" / "vectors",
                base,
                script_dir / ".." / ".." / base / "crates" / "crypto" / "xcr-crypto" / "tests" / "vectors",
            ]
        )

    candidates.extend(
        [
            script_dir / ".." / ".." / ".." / "xcr-protocol" / "crates" / "crypto" / "xcr-crypto" / "tests" / "vectors",
            script_dir / ".." / ".." / ".." / "xcr-immutable" / "crates" / "crypto" / "xcr-crypto" / "tests" / "vectors",
        ]
    )

    for cand in candidates:
        resolved = cand.resolve()
        if (resolved / "wycheproof").is_dir():
            return resolved
        searched.append(resolved)

    searched_text = "\n".join(f"  - {p}" for p in searched)
    raise FileNotFoundError(
        "Could not locate xcr-crypto test vectors directory. "
        "Set XCR_PROTOCOL_DIR or pass --protocol-dir.\nSearched:\n" + searched_text
    )


def crypto_hash(algo: hashes.HashAlgorithm, data: bytes) -> bytes:
    digest = hashes.Hash(algo)
    digest.update(data)
    return digest.finalize()


def crypto_hmac_digest(algo: hashes.HashAlgorithm, key: bytes, data: bytes) -> bytes:
    h = crypto_hmac.HMAC(key, algo)
    h.update(data)
    return h.finalize()


def parse_cavp_rsp(path: Path) -> list[dict[str, str]]:
    """Parses NIST CAVP `.rsp` files (Msg/MD or Msg/Output pairs)."""
    cases: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("["):
            if cur:
                cases.append(cur)
                cur = {}
            continue
        if "=" in line:
            k, v = [p.strip() for p in line.split("=", 1)]
            cur[k] = v
    if cur:
        cases.append(cur)
    return cases


def check_cavp_hashes(r: Report, vectors_dir: Path) -> None:
    hash_files: list[tuple[str, hashes.HashAlgorithm]] = [
        ("fips180/SHA256ShortMsg.rsp", hashes.SHA256()),
        ("fips180/SHA256LongMsg.rsp", hashes.SHA256()),
        ("fips202/SHA3_256ShortMsg.rsp", hashes.SHA3_256()),
        ("fips202/SHA3_256LongMsg.rsp", hashes.SHA3_256()),
        ("fips202/SHA3_512ShortMsg.rsp", hashes.SHA3_512()),
        ("fips202/SHA3_512LongMsg.rsp", hashes.SHA3_512()),
    ]
    for rel, algo in hash_files:
        for case in parse_cavp_rsp(vectors_dir / rel):
            if "Msg" not in case or "MD" not in case:
                continue
            bit_len = int(case["Len"])
            if bit_len % 8 != 0:
                continue
            msg = b"" if bit_len == 0 else bytes.fromhex(case["Msg"])[: bit_len // 8]
            want = bytes.fromhex(case["MD"])
            got = crypto_hash(algo, msg)
            r.eq(f"CAVP {rel} len={bit_len}", got, want)

    for rel in ("fips202/SHAKE256ShortMsg.rsp", "fips202/SHAKE256LongMsg.rsp"):
        for case in parse_cavp_rsp(vectors_dir / rel):
            if "Msg" not in case or "Output" not in case:
                continue
            bit_len = int(case["Len"])
            if bit_len % 8 != 0:
                continue
            msg = b"" if bit_len == 0 else bytes.fromhex(case["Msg"])[: bit_len // 8]
            want = bytes.fromhex(case["Output"])
            got = crypto_hash(hashes.SHAKE256(len(want)), msg)
            r.eq(f"CAVP {rel} len={bit_len}", got, want)

    for case in parse_cavp_rsp(vectors_dir / "fips202/SHAKE256VariableOut.rsp"):
        if "Msg" not in case or "Output" not in case or "Outputlen" not in case:
            continue
        out_bits = int(case["Outputlen"])
        if out_bits % 8 != 0:
            continue
        msg = bytes.fromhex(case["Msg"])
        want = bytes.fromhex(case["Output"])
        got = crypto_hash(hashes.SHAKE256(out_bits // 8), msg)
        r.eq(f"CAVP SHAKE256VariableOut out={out_bits}", got, want)


def check_wycheproof(r: Report, vectors_dir: Path) -> None:
    # 1. Wycheproof ChaCha20-Poly1305
    doc = json.loads((vectors_dir / "wycheproof/chacha20_poly1305_test.json").read_text(encoding="utf-8"))
    for group in doc["testGroups"]:
        for tc in group["tests"]:
            tc_id = tc["tcId"]
            key = bytes.fromhex(tc["key"])
            iv = bytes.fromhex(tc["iv"])
            aad = bytes.fromhex(tc["aad"])
            msg = bytes.fromhex(tc["msg"])
            ct = bytes.fromhex(tc["ct"])
            tag = bytes.fromhex(tc["tag"])
            valid = tc["result"] != "invalid"
            if len(key) != 32 or len(iv) != 12:
                continue
            cipher = ChaCha20Poly1305(key)
            if valid:
                sealed = cipher.encrypt(iv, msg, aad)
                r.eq(f"Wycheproof ChaCha20-Poly1305 seal tc={tc_id}", sealed, ct + tag)
                opened = cipher.decrypt(iv, ct + tag, aad)
                r.eq(f"Wycheproof ChaCha20-Poly1305 open tc={tc_id}", opened, msg)
            else:
                rejected = False
                try:
                    cipher.decrypt(iv, ct + tag, aad)
                except InvalidTag:
                    rejected = True
                r.ok(f"Wycheproof ChaCha20-Poly1305 reject tc={tc_id}", rejected)

    # 2. Wycheproof X25519
    doc = json.loads((vectors_dir / "wycheproof/x25519_test.json").read_text(encoding="utf-8"))
    for group in doc["testGroups"]:
        for tc in group["tests"]:
            tc_id = tc["tcId"]
            priv_b = bytes.fromhex(tc["private"])
            pub_b = bytes.fromhex(tc["public"])
            want = bytes.fromhex(tc["shared"])
            flags = set(tc.get("flags", []))
            priv = x25519.X25519PrivateKey.from_private_bytes(priv_b)
            pub = x25519.X25519PublicKey.from_public_bytes(pub_b)
            if "ZeroSharedSecret" in flags or want == b"\x00" * 32:
                # OpenSSL rejects all-zero shared secrets by raising ValueError (matching RFC 7748
                # contributory check; xcr-crypto's raw x25519 returns 0x00*32 and rejects via
                # is_canonical_high_order_x25519_point / zero check).
                try:
                    shared = priv.exchange(pub)
                    r.eq(f"Wycheproof X25519 zero tc={tc_id}", shared, want)
                except ValueError:
                    r.ok(f"Wycheproof X25519 zero-reject tc={tc_id}", True)
            else:
                r.eq(f"Wycheproof X25519 tc={tc_id}", priv.exchange(pub), want)


def check_pinned_xcr_crypto_vectors(r: Report) -> None:
    """Cross-checks exact RFC/FIPS/P-256 vectors embedded in `xcr-crypto` unit tests."""
    # FIPS 180-4 SHA-512 (xcr-crypto/src/sha256.rs::sha512_tests)
    r.eq(
        "FIPS 180-4 SHA-512 empty",
        crypto_hash(hashes.SHA512(), b"").hex(),
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
        "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
    )
    r.eq(
        "FIPS 180-4 SHA-512 abc",
        crypto_hash(hashes.SHA512(), b"abc").hex(),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    )
    msg_896 = (
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
        b"ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
    )
    r.eq(
        "FIPS 180-4 SHA-512 896-bit",
        crypto_hash(hashes.SHA512(), msg_896).hex(),
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
        "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
    )

    # RFC 4231 HMAC-SHA256 & HMAC-SHA512
    r.eq(
        "RFC 4231 HMAC-SHA256 TC2",
        crypto_hmac_digest(hashes.SHA256(), b"Jefe", b"what do ya want for nothing?").hex(),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
    )
    r.eq(
        "RFC 4231 HMAC-SHA512 TC2",
        crypto_hmac_digest(hashes.SHA512(), b"Jefe", b"what do ya want for nothing?").hex(),
        "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
        "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
    )
    r.eq(
        "RFC 4231 HMAC-SHA512 TC6 (>128B key)",
        crypto_hmac_digest(
            hashes.SHA512(),
            b"\xaa" * 131,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        ).hex(),
        "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352"
        "6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
    )

    # RFC 5869 HKDF-SHA256 Test Case 1
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    okm = HKDF(algorithm=hashes.SHA256(), length=42, salt=salt, info=info).derive(ikm)
    r.eq(
        "RFC 5869 HKDF-SHA256 TC1",
        okm.hex(),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865",
    )

    # RFC 6979 A.2.5 NIST P-256 ECDSA vectors (matching xcr-crypto/src/p256.rs::tests)
    sk_int = int("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721", 16)
    priv = ec.derive_private_key(sk_int, ec.SECP256R1())
    pub = priv.public_key()
    pub_uncomp = pub.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    want_uncomp = (
        b"\x04"
        + bytes.fromhex("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6")
        + bytes.fromhex("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299")
    )
    r.eq("P-256 RFC 6979 A.2.5 uncompressed pubkey", pub_uncomp, want_uncomp)

    # Verify both high-S ("sample") and low-S normalized ("sample", "test") with OpenSSL
    r_sample = int("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716", 16)
    s_sample_hi = int("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8", 16)
    s_sample_lo = P256_ORDER - s_sample_hi
    r.ok("P-256 sample high-S > n/2", s_sample_hi > P256_HALF_ORDER)
    r.ok("P-256 sample low-S <= n/2", 1 <= s_sample_lo <= P256_HALF_ORDER)
    for label, s_val in [("high-S", s_sample_hi), ("low-S", s_sample_lo)]:
        der = utils.encode_dss_signature(r_sample, s_val)
        pub.verify(der, b"sample", ec.ECDSA(hashes.SHA256()))
        r.ok(f"P-256 RFC 6979 'sample' OpenSSL verify ({label})", True)

    r_test = int("F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367", 16)
    s_test = int("019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083", 16)
    pub.verify(utils.encode_dss_signature(r_test, s_test), b"test", ec.ECDSA(hashes.SHA256()))
    r.ok("P-256 RFC 6979 'test' OpenSSL verify", True)

    # Verify strict ASN.1 DER round-trip via OpenSSL `encode_dss_signature` / `decode_dss_signature`
    r_dec, s_dec = utils.decode_dss_signature(
        bytes.fromhex("300702020080020101")
    )
    r.eq("ASN.1 DER r=0x80 s=0x01", (r_dec, s_dec), (0x80, 0x01))


def run_live_rust_bridge(r: Report, rust_bin: Path, iterations: int) -> None:
    proc = subprocess.Popen(
        [str(rust_bin), "--py-bridge"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None

    def call(payload: dict[str, Any]) -> dict[str, Any]:
        proc.stdin.write(json.dumps(payload) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        if not line:
            stderr = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"xcr-differential --py-bridge exited early: {stderr}")
        return json.loads(line)

    try:
        # 1. Hashes (SHA-256, SHA-512, SHA3-256, SHA3-512, SHAKE256)
        for i in range(iterations):
            msg_len = 0 if i == 0 else (2048 if i % 10 == 0 else (i * 37) % 311)
            msg = secrets.token_bytes(msg_len)
            shake_len = (i * 19) % 256
            got = call({"op": "hashes", "msg": msg.hex(), "shake_len": shake_len})
            r.eq(f"live sha256 #{i}", got["sha256"], crypto_hash(hashes.SHA256(), msg).hex())
            r.eq(f"live sha512 #{i}", got["sha512"], crypto_hash(hashes.SHA512(), msg).hex())
            r.eq(f"live sha3_256 #{i}", got["sha3_256"], crypto_hash(hashes.SHA3_256(), msg).hex())
            r.eq(f"live sha3_512 #{i}", got["sha3_512"], crypto_hash(hashes.SHA3_512(), msg).hex())
            want_shake = b"" if shake_len == 0 else crypto_hash(hashes.SHAKE256(shake_len), msg)
            r.eq(f"live shake256 #{i}", got["shake256"], want_shake.hex())

        # 2. HMAC-SHA256, HMAC-SHA512, HMAC-SHA3-512
        for klen in (0, 1, 32, 64, 65, 72, 73, 128, 129, 200):
            key = secrets.token_bytes(klen)
            msg = secrets.token_bytes(173)
            got = call({"op": "hmac", "key": key.hex(), "msg": msg.hex()})
            r.eq(
                f"live hmac_sha256 klen={klen}",
                got["hmac_sha256"],
                crypto_hmac_digest(hashes.SHA256(), key, msg).hex(),
            )
            r.eq(
                f"live hmac_sha512 klen={klen}",
                got["hmac_sha512"],
                crypto_hmac_digest(hashes.SHA512(), key, msg).hex(),
            )
            r.eq(
                f"live hmac_sha3_512 klen={klen}",
                got["hmac_sha3_512"],
                std_hmac.new(key, msg, hashlib.sha3_512).hexdigest(),
            )

        # 3. HKDF-SHA256
        for i in range(iterations):
            salt = b"" if i % 3 == 0 else secrets.token_bytes(1 + (i * 11) % 80)
            ikm = secrets.token_bytes(1 + (i * 13) % 96)
            info = secrets.token_bytes((i * 7) % 64)
            out_len = 1 + (i * 23) % 200
            got = call(
                {
                    "op": "hkdf_sha256",
                    "salt": salt.hex(),
                    "ikm": ikm.hex(),
                    "info": info.hex(),
                    "out_len": out_len,
                }
            )
            eff_salt = salt if salt else (b"\x00" * 32)
            want_prk = crypto_hmac_digest(hashes.SHA256(), eff_salt, ikm)
            want_okm = HKDF(
                algorithm=hashes.SHA256(),
                length=out_len,
                salt=salt if salt else None,
                info=info,
            ).derive(ikm)
            r.eq(f"live hkdf_sha256 ok #{i}", got["ok"], True)
            r.eq(f"live hkdf_sha256 prk #{i}", got["prk"], want_prk.hex())
            r.eq(f"live hkdf_sha256 okm #{i}", got["okm"], want_okm.hex())

        # 4. ChaCha20-Poly1305
        for i in range(iterations):
            key = secrets.token_bytes(32)
            nonce = secrets.token_bytes(12)
            aad = secrets.token_bytes((i * 5) % 64)
            pt = secrets.token_bytes((i * 29) % 512)
            got = call(
                {
                    "op": "chacha20poly1305",
                    "key": key.hex(),
                    "nonce": nonce.hex(),
                    "aad": aad.hex(),
                    "plaintext": pt.hex(),
                }
            )
            sealed = ChaCha20Poly1305(key).encrypt(nonce, pt, aad)
            r.eq(f"live chacha20poly1305 ct+tag #{i}", got["ciphertext"] + got["tag"], sealed.hex())
            r.eq(f"live chacha20poly1305 open_ok #{i}", got["open_ok"], True)
            r.eq(f"live chacha20poly1305 plaintext #{i}", got["plaintext"], pt.hex())
            r.eq(f"live chacha20poly1305 forged_rejected #{i}", got["open_forged_ok"], False)

        # 5. X25519
        for i in range(iterations):
            priv_a = x25519.X25519PrivateKey.generate()
            priv_b = x25519.X25519PrivateKey.generate()
            sk_a = priv_a.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
            pk_a = priv_a.public_key().public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
            pk_b = priv_b.public_key().public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
            got = call({"op": "x25519", "sk": sk_a.hex(), "pk": pk_b.hex()})
            r.eq(f"live x25519 basepoint #{i}", got["basepoint"], pk_a.hex())
            r.eq(f"live x25519 shared #{i}", got["shared"], priv_a.exchange(priv_b.public_key()).hex())

        # 6. NIST P-256 ECDSA + ASN.1 DER + Low-S + SEC1 + WebAuthn strict (OpenSSL signs, xcr-crypto verifies!)
        for i in range(iterations):
            priv = ec.generate_private_key(ec.SECP256R1())
            sk_bytes = priv.private_numbers().private_value.to_bytes(32, "big")
            pub = priv.public_key()
            want_uncomp = pub.public_bytes(
                serialization.Encoding.X962,
                serialization.PublicFormat.UncompressedPoint,
            )
            want_comp = pub.public_bytes(
                serialization.Encoding.X962,
                serialization.PublicFormat.CompressedPoint,
            )
            msg = secrets.token_bytes((i * 41) % 300)
            der_sig = priv.sign(msg, ec.ECDSA(hashes.SHA256()))
            r_int, s_int = utils.decode_dss_signature(der_sig)
            want_raw_rs = r_int.to_bytes(32, "big") + s_int.to_bytes(32, "big")
            is_high_s = s_int > P256_HALF_ORDER
            low_s_int = P256_ORDER - s_int if is_high_s else s_int
            want_low_s_rs = r_int.to_bytes(32, "big") + low_s_int.to_bytes(32, "big")

            got = call(
                {
                    "op": "p256_verify",
                    "sk": sk_bytes.hex(),
                    "msg": msg.hex(),
                    "der_sig": der_sig.hex(),
                }
            )
            r.eq(f"live p256 pk uncompressed #{i}", got["pk_uncompressed"], want_uncomp.hex())
            r.eq(f"live p256 pk compressed #{i}", got["pk_compressed"], want_comp.hex())
            r.eq(f"live p256 der_to_raw_rs #{i}", got["raw_rs"], want_raw_rs.hex())
            r.eq(f"live p256 normalize_low_s #{i}", got["low_s_rs"], want_low_s_rs.hex())
            # High-S must be rejected by verify_p256_low_s, low-S must be accepted
            r.eq(f"live p256 raw high-S gate #{i}", got["verify_raw_uncomp"], not is_high_s)
            r.eq(f"live p256 verify_low_s uncompressed #{i}", got["verify_low_uncomp"], True)
            r.eq(f"live p256 verify_low_s compressed #{i}", got["verify_low_comp"], True)
            r.eq(f"live p256 verify_prehash_low_s #{i}", got["verify_prehash_low"], True)
            r.eq(f"live p256 tampered msg rejected #{i}", got["verify_tampered_msg"], False)

            # OpenSSL-signed WebAuthn strict assertion verified by xcr_crypto::verify_webauthn_p256_strict
            if i < 10:
                rp_id = b"wallet.credits.example"
                origin = b"https://wallet.credits.example"
                rp_id_hash = crypto_hash(hashes.SHA256(), rp_id)
                challenge = secrets.token_bytes(32)
                b64_ch = base64.urlsafe_b64encode(challenge).rstrip(b"=").decode("ascii")
                client_data_json = json.dumps(
                    {
                        "type": "webauthn.get",
                        "challenge": b64_ch,
                        "origin": origin.decode("ascii"),
                        "crossOrigin": False,
                    },
                    separators=(",", ":"),
                ).encode("utf-8")
                auth_data = rp_id_hash + bytes([0x05]) + (i + 1).to_bytes(4, "big")  # UP | UV
                cdh = crypto_hash(hashes.SHA256(), client_data_json)
                wa_der = priv.sign(auth_data + cdh, ec.ECDSA(hashes.SHA256()))
                wa_r, wa_s = utils.decode_dss_signature(wa_der)
                if wa_s > P256_HALF_ORDER:
                    wa_s = P256_ORDER - wa_s
                wa_rs = wa_r.to_bytes(32, "big") + wa_s.to_bytes(32, "big")

                wa_ok = call(
                    {
                        "op": "p256_webauthn",
                        "pk": want_comp.hex(),
                        "auth_data": auth_data.hex(),
                        "client_data_json": client_data_json.hex(),
                        "challenge": challenge.hex(),
                        "rp_id_hash": rp_id_hash.hex(),
                        "origin": origin.hex(),
                        "require_uv": True,
                        "sig_rs": wa_rs.hex(),
                    }
                )
                r.eq(f"live p256 webauthn strict valid #{i}", wa_ok["ok"], True)

                wa_bad_origin = call(
                    {
                        "op": "p256_webauthn",
                        "pk": want_comp.hex(),
                        "auth_data": auth_data.hex(),
                        "client_data_json": client_data_json.hex(),
                        "challenge": challenge.hex(),
                        "rp_id_hash": rp_id_hash.hex(),
                        "origin": b"https://evil.example".hex(),
                        "require_uv": True,
                        "sig_rs": wa_rs.hex(),
                    }
                )
                r.eq(f"live p256 webauthn strict wrong origin #{i}", wa_bad_origin["ok"], False)

        # Verify malformed ASN.1 DER inputs are rejected by xcr-crypto
        for bad_der in (
            b"",
            b"\x30\x07\x02\x02\x00\x7f\x02\x01\x01",  # redundant leading zero
            b"\x30\x06\x02\x01\x80\x02\x01\x01",      # negative r
            b"\x30\x81\x06\x02\x01\x01\x02\x01\x01",  # long-form length
            b"\x30\x06\x02\x01\x01\x02\x01\x01\x00",  # trailing garbage
        ):
            got = call(
                {
                    "op": "p256_verify",
                    "sk": (1).to_bytes(32, "big").hex(),
                    "msg": b"x".hex(),
                    "der_sig": bad_der.hex(),
                }
            )
            r.eq(f"live p256 bad DER rejected {bad_der.hex()}", got["raw_rs"], None)
    finally:
        proc.stdin.close()
        rc = proc.wait(timeout=15)
        r.eq("xcr-differential --py-bridge exit code", rc, 0)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol-dir", default=None, help="Path to xcr-protocol / xcr-immutable checkout")
    parser.add_argument(
        "--rust-bin",
        default=os.environ.get("XCR_DIFF_BIN"),
        help="Optional path to compiled xcr-differential binary for live --py-bridge cross-checks",
    )
    parser.add_argument("--iterations", type=int, default=40, help="Live randomized iterations per primitive")
    args = parser.parse_args()

    vectors_dir = resolve_vectors_dir(args.protocol_dir)
    print(f"Python {sys.version.split()[0]} | vectors: {vectors_dir}")

    total = Report()
    suites: list[tuple[str, Any]] = [
        ("NIST CAVP SHA-256 / SHA3 / SHAKE256", lambda r: check_cavp_hashes(r, vectors_dir)),
        ("Wycheproof ChaCha20-Poly1305 & X25519", lambda r: check_wycheproof(r, vectors_dir)),
        ("Pinned xcr-crypto SHA-512/HMAC/HKDF/P-256", check_pinned_xcr_crypto_vectors),
    ]
    if args.rust_bin:
        rust_bin = Path(args.rust_bin)
        suites.append(
            (
                f"Live xcr-crypto bridge ({rust_bin.name})",
                lambda r: run_live_rust_bridge(r, rust_bin, args.iterations),
            )
        )

    for name, fn in suites:
        sub = Report()
        fn(sub)
        print(f"{name:<44} {sub.checks:>8} checks, {len(sub.failures)} mismatches")
        total.checks += sub.checks
        total.failures.extend(sub.failures)

    if total.failures:
        for f in total.failures:
            print(f"MISMATCH {f}")
        return 1

    print(f"all {total.checks} OpenSSL/cryptography differential checks agree")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
