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

"""
Optional Mainnet Genesis Header-Chain Courier (`2027-01-01T00:00:00Z`).

A Mainnet `xcr-node` fetches and verifies its own genesis proof from public Bitcoin peers
(`:8333`). This script is only a second way to deliver the same proof, for a node that cannot
reach Bitcoin peers: it reads headers over HTTPS (TLS 1.2+) from public Esplora APIs and hands
them to the node with `xcr-cli unlock-genesis-headers --headers-file`.

It is a courier, not a judge. The node checks every header itself against the Bitcoin checkpoint
compiled into the release: the unbroken chain from that checkpoint, Bitcoin's real difficulty on
every header, the lowest-height block dated at or after genesis, and six blocks on top of it.
This courier also fails closed locally on malformed responses, non-HTTPS redirects, invalid
Proof-of-Work, future timestamps, MTP-11 violations, and cross-API starvation so a compromised
endpoint cannot stall delivery.

Operational configuration (environment variables in `xcr-core`; never mutates frozen `xcr-protocol`):

- `XCR_BTC_CHECKPOINT_HEIGHT` (required): positive decimal Bitcoin height of the checkpoint
  pinned in the release, as printed by `xcr-node genesis-status`.
- `XCR_BTC_CHECKPOINT_HASH` (optional): 64-hex lowercase block hash of the checkpoint, to catch
  a wrong height or dishonest API immediately.
- `XCR_BTC_EXPECTED_CROSSING_HASH` (optional): post-launch operational 64-hex crossing block
  hash hint (kept strictly outside read-only `xcr-protocol`).
- `XCR_ESPLORA_URLS` (optional): comma-separated `https://...` Esplora API base URLs overriding
  the built-in public Esplora defaults.
- `XCR_MAINNET_RPC`, `XCR_CLI_BIN`, `XCR_GENESIS_HEADERS_FILE`: where the node listens, the CLI
  binary, and the node's `genesis_headers.bin`.
- `XCR_ADMIN_COOKIE`: read by `xcr-cli` itself, the node's `admin.cookie` path (never passed in
  CLI argv).
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import os
import re
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

MAINNET_GENESIS_UNIX = 1_798_761_600  # 2027-01-01T00:00:00Z
CONFIRMATIONS = 6  # fixed by the protocol (GENESIS_CROSSING_CONFIRMATIONS)
MAX_HEADERS = 1_024  # fixed by the protocol (MAX_GENESIS_CHAIN_HEADERS)
MAINNET_BTC_HEADER_MIN_ZERO_BITS = 68  # fixed by the protocol (MAINNET_BTC_HEADER_MIN_ZERO_BITS)
BITCOIN_MAINNET_POW_LIMIT_BITS = 0x1D00_FFFF  # fixed by the protocol (BITCOIN_MAINNET_POW_LIMIT_BITS)
BITCOIN_MAX_FUTURE_BLOCK_TIME_SECS = 2 * 3_600  # fixed by the protocol (2h future limit)

NODE_ADDR = os.environ.get("XCR_MAINNET_RPC", "127.0.0.1:9500").strip()
CLI_BIN = os.environ.get("XCR_CLI_BIN", "/usr/local/bin/xcr-cli").strip()
HEADERS_DONE_FILE = os.environ.get(
    "XCR_GENESIS_HEADERS_FILE", "/var/lib/credit-mainnet/genesis_headers.bin"
).strip()
CHECKPOINT_HEIGHT = os.environ.get("XCR_BTC_CHECKPOINT_HEIGHT", "").strip()
CHECKPOINT_HASH = os.environ.get("XCR_BTC_CHECKPOINT_HASH", "").strip().lower()
EXPECTED_CROSSING_HASH = (
    os.environ.get("XCR_BTC_EXPECTED_CROSSING_HASH", "").strip().lower()
)

DEFAULT_ESPLORA_BASES = [
    ("mempool.space", "https://mempool.space/api"),
    ("blockstream.info", "https://blockstream.info/api"),
    ("mempool.emzy.de", "https://mempool.emzy.de/api"),
]

MAX_HTTP_RESPONSE_BYTES = 4096
MAX_LOG_ERROR_CHARS = 256
HTTP_TIMEOUT_SECS = 10
CLI_TIMEOUT_SECS = 60

HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX_160_RE = re.compile(r"^[0-9a-fA-F]{160}$")
ASCII_UINT_RE = re.compile(r"^[0-9]+$")
ASCII_POS_INT_RE = re.compile(r"^[1-9][0-9]*$")
CTRL_CHAR_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069\u061c]"
)


def sanitize_log_text(text: str, max_chars: int | None = None) -> str:
    """Strips ANSI CSI/OSC escapes and control/BiDi characters, optionally truncating length."""
    cleaned = CTRL_CHAR_RE.sub("", text)
    if max_chars is not None and len(cleaned) > max_chars:
        return cleaned[:max_chars] + "..."
    return cleaned


def _require_global_ip(addr_str: str, context: str) -> None:
    """Rejects private, loopback, link-local, unspecified, multicast, or reserved IPs (`RB1-MED-03`)."""
    ip = ipaddress.ip_address(addr_str)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_multicast
        or ip.is_reserved
    ):
        raise ValueError(f"refusing non-global IP address {ip} for {context}")


def validate_https_url(url: str) -> str:
    """Ensures `url` is strictly HTTPS with a global host, no embedded credentials, and no control chars."""
    if not url or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in url):
        raise ValueError("URL contains whitespace or control characters")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError(f"refusing non-HTTPS URL: {sanitize_log_text(url, MAX_LOG_ERROR_CHARS)}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("refusing URL with embedded credentials")
    if parsed.fragment:
        raise ValueError("refusing URL with fragment")
    host = parsed.hostname.strip().rstrip(".")
    if not host or host.lower() in {"localhost", "localhost.localdomain"}:
        raise ValueError(f"refusing local hostname in URL: {sanitize_log_text(host, 64)}")
    try:
        _require_global_ip(host, host)
    except ValueError as exc:
        # Distinguish a genuine literal IP that failed globalness from a DNS hostname.
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise exc
    return url.rstrip("/")


def validate_resolved_global_ips(url: str) -> list[str]:
    """Resolves `url`'s host, rejects any non-global IP, and returns validated unique global IP literals."""
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").strip().rstrip(".")
    port = parsed.port or 443
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(
            f"DNS resolution failed for {sanitize_log_text(host, 128)}: "
            f"{sanitize_log_text(str(exc), MAX_LOG_ERROR_CHARS)}"
        ) from exc
    if not infos:
        raise ValueError(f"DNS returned no addresses for {sanitize_log_text(host, 128)}")
    validated: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr:
            ip_str = str(sockaddr[0])
            _require_global_ip(ip_str, host)
            if ip_str not in validated:
                validated.append(ip_str)
    if not validated:
        raise ValueError(f"DNS returned no usable addresses for {sanitize_log_text(host, 128)}")
    return validated


def validate_node_addr(addr: str) -> str:
    """Validates `host:port` or `[ipv6]:port` for `--node`."""
    if not addr or any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in addr):
        raise ValueError("XCR_MAINNET_RPC contains whitespace or control characters")
    if addr.startswith("["):
        end = addr.find("]:")
        if end <= 1:
            raise ValueError(f"invalid IPv6 XCR_MAINNET_RPC: {addr!r}")
        host = addr[1:end]
        port_s = addr[end + 2 :]
    else:
        if ":" not in addr:
            raise ValueError(f"XCR_MAINNET_RPC must be host:port, got {addr!r}")
        host, port_s = addr.rsplit(":", 1)
    if not host or not ASCII_POS_INT_RE.fullmatch(port_s):
        raise ValueError(f"invalid XCR_MAINNET_RPC: {addr!r}")
    port = int(port_s)
    if not (1 <= port <= 65535):
        raise ValueError(f"XCR_MAINNET_RPC port out of range: {port}")
    return addr


def configured_esplora_bases() -> list[tuple[str, str]]:
    """Returns built-in or operator-overridden (`XCR_ESPLORA_URLS`) HTTPS Esplora endpoints."""
    raw = os.environ.get("XCR_ESPLORA_URLS", "").strip()
    if not raw:
        return list(DEFAULT_ESPLORA_BASES)
    bases: list[tuple[str, str]] = []
    for item in raw.split(","):
        cleaned = validate_https_url(item.strip())
        host = urllib.parse.urlsplit(cleaned).hostname or cleaned
        bases.append((host, cleaned))
    if not bases:
        raise ValueError("XCR_ESPLORA_URLS yielded no endpoints")
    return bases


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned to a pre-validated global IP with TLS SNI + cert verification for `hostname` (`LO-08`)."""

    def __init__(
        self,
        hostname: str,
        pinned_ip: str,
        port: int = 443,
        *,
        timeout: float = HTTP_TIMEOUT_SECS,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(hostname, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip
        self._sni_hostname = hostname

    def connect(self) -> None:
        # Connect strictly to the already-validated literal IP so no second DNS lookup can
        # rebind to a loopback/RFC1918/metadata address (DNS rebinding TOCTOU defense).
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(
                sock, server_hostname=self._sni_hostname
            )
        except Exception:
            sock.close()
            raise


def _build_tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


_TLS_CONTEXT = _build_tls_context()


def fetch_text(url: str) -> str:
    validate_https_url(url)
    pinned_ips = validate_resolved_global_ips(url)
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").strip().rstrip(".")
    port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    host_header = f"[{host}]" if ":" in host else host
    if port != 443:
        host_header = f"{host_header}:{port}"
    headers = {
        "Host": host_header,
        "User-Agent": "Credits-Genesis-Watcher/1.0",
        "Connection": "close",
    }

    last_transport_err: Exception | None = None
    for pinned_ip in pinned_ips:
        conn = _PinnedHTTPSConnection(
            host,
            pinned_ip,
            port=port,
            timeout=HTTP_TIMEOUT_SECS,
            context=_TLS_CONTEXT,
        )
        try:
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            if 300 <= resp.status < 400:
                raise ValueError(f"refusing HTTP redirect ({resp.status})")
            if resp.status != 200:
                reason = sanitize_log_text(str(resp.reason or ""), MAX_LOG_ERROR_CHARS)
                raise ValueError(f"HTTP {resp.status} error: {reason}")
            data = resp.read(MAX_HTTP_RESPONSE_BYTES + 1)
            if len(data) > MAX_HTTP_RESPONSE_BYTES:
                raise ValueError(
                    f"response from {url} exceeded {MAX_HTTP_RESPONSE_BYTES} bytes"
                )
            return data.decode("utf-8").strip()
        except ValueError:
            raise
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            last_transport_err = exc
        finally:
            conn.close()

    snippet = sanitize_log_text(str(last_transport_err or "connect failed"), MAX_LOG_ERROR_CHARS)
    raise ValueError(f"HTTP transport error: {snippet}") from None


def dsha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def block_hash_hex(raw_80: bytes) -> str:
    """The block hash as explorers show it (big-endian hex)."""
    return dsha256(raw_80)[::-1].hex()


def header_time(raw_80: bytes) -> int:
    return struct.unpack("<I", raw_80[68:72])[0]


def header_bits(raw_80: bytes) -> int:
    return struct.unpack("<I", raw_80[72:76])[0]


def compact_bits_to_target(bits: int) -> int:
    """Decodes Bitcoin compact `nBits` into a 256-bit integer target, failing closed on invalid encodings."""
    exponent = (bits >> 24) & 0xFF
    mantissa = bits & 0x007F_FFFF
    negative = (bits & 0x0080_0000) != 0
    if mantissa == 0 or negative:
        raise ValueError(f"invalid compact nBits 0x{bits:08x}")
    if exponent <= 3:
        target = mantissa >> (8 * (3 - exponent))
    else:
        shift = 8 * (exponent - 3)
        if shift >= 256 or (mantissa << shift) >= (1 << 256):
            raise ValueError(f"compact nBits overflow 0x{bits:08x}")
        target = mantissa << shift
    if target <= 0:
        raise ValueError(f"zero target from nBits 0x{bits:08x}")
    return target


BITCOIN_MAINNET_POW_LIMIT_TARGET = compact_bits_to_target(BITCOIN_MAINNET_POW_LIMIT_BITS)


def verify_header_pow(
    raw_80: bytes,
    min_zero_bits: int = MAINNET_BTC_HEADER_MIN_ZERO_BITS,
    pow_limit_target: int = BITCOIN_MAINNET_POW_LIMIT_TARGET,
) -> bytes:
    """Verifies an 80-byte Bitcoin header meets its own `nBits` target, PoW limit, and zero-bit floor."""
    if len(raw_80) != 80:
        raise ValueError(f"expected 80-byte header, got {len(raw_80)}")
    target = compact_bits_to_target(header_bits(raw_80))
    if target > pow_limit_target:
        raise ValueError("header nBits exceeds Bitcoin Mainnet PoW limit")
    internal_hash = dsha256(raw_80)
    hash_int = int.from_bytes(internal_hash, "little")
    if hash_int > target:
        raise ValueError("header hash does not meet its nBits Proof-of-Work target")
    leading_zero_bits = 256 - hash_int.bit_length()
    if leading_zero_bits < min_zero_bits:
        raise ValueError(
            f"header hash has only {leading_zero_bits} leading zero bits (need >= {min_zero_bits})"
        )
    return internal_hash


def fetch_header(base_url: str, height: int) -> bytes:
    block_hash = fetch_text(f"{base_url}/block-height/{height}").lower()
    if not HEX_64_RE.fullmatch(block_hash):
        raise ValueError(f"malformed block hash at height {height}")
    header_hex = fetch_text(f"{base_url}/block/{block_hash}/header")
    if not HEX_160_RE.fullmatch(header_hex):
        raise ValueError(f"malformed 80-byte header hex at height {height}")
    raw = bytes.fromhex(header_hex)
    if len(raw) != 80 or block_hash_hex(raw) != block_hash:
        raise ValueError(f"header at height {height} does not match its hash")
    verify_header_pow(raw)
    return raw


def find_buried_crossing(
    checkpoint_height: int,
    chain: list[bytes],
    expected_crossing_hash: str = "",
) -> tuple[int, str, bytes] | None:
    """Returns `(height, block_hash, proof_bytes)` once `chain` buries the first 2027 crossing block."""
    crossing = next(
        (i for i in range(1, len(chain)) if header_time(chain[i]) >= MAINNET_GENESIS_UNIX),
        None,
    )
    if crossing is None or len(chain) - 1 < crossing + CONFIRMATIONS:
        return None
    crossing_hash = block_hash_hex(chain[crossing])
    if expected_crossing_hash and crossing_hash != expected_crossing_hash:
        del chain[:]
        raise ValueError(
            f"crossing block {crossing_hash} does not match XCR_BTC_EXPECTED_CROSSING_HASH"
        )
    proof = chain[1 : crossing + CONFIRMATIONS + 1]
    return checkpoint_height + crossing, crossing_hash, b"".join(proof)


def build_chain(
    base_url: str,
    checkpoint_height: int,
    chain: list[bytes],
    *,
    checkpoint_hash: str = CHECKPOINT_HASH,
    expected_crossing_hash: str = EXPECTED_CROSSING_HASH,
    now_unix: int | None = None,
) -> tuple[int, str, bytes] | None:
    """
    Extends `chain` (the headers above the checkpoint read so far) and returns the proof bytes
    once the crossing block is buried, or `None` while it is not. A header that does not link to
    the one before it means the API moved to another branch: the chain is read again from the
    checkpoint.
    """
    if now_unix is None:
        now_unix = int(time.time())
    latest_allowed_time = now_unix + BITCOIN_MAX_FUTURE_BLOCK_TIME_SECS

    tip_text = fetch_text(f"{base_url}/blocks/tip/height")
    if not ASCII_UINT_RE.fullmatch(tip_text):
        raise ValueError(
            f"malformed tip height response: {sanitize_log_text(tip_text, MAX_LOG_ERROR_CHARS)!r}"
        )
    tip_height = int(tip_text)
    if tip_height < checkpoint_height:
        raise ValueError(
            f"API tip height {tip_height} is behind checkpoint height {checkpoint_height}"
        )

    if not chain:
        checkpoint_raw = fetch_header(base_url, checkpoint_height)
        got_checkpoint_hash = block_hash_hex(checkpoint_raw)
        if checkpoint_hash and got_checkpoint_hash != checkpoint_hash:
            raise ValueError(
                f"block {checkpoint_height} is {got_checkpoint_hash}, not the pinned checkpoint"
            )
        if header_time(checkpoint_raw) >= MAINNET_GENESIS_UNIX:
            raise ValueError(
                f"checkpoint block {checkpoint_height} is not dated before Mainnet Genesis"
            )
        chain.append(checkpoint_raw)

    # Check if an already-cached chain buries the crossing block (handles transient CLI retry
    # even when `tip_height` has not yet advanced).
    existing_hit = find_buried_crossing(checkpoint_height, chain, expected_crossing_hash)
    if existing_hit is not None:
        return existing_hit

    # `chain[0]` is the checkpoint itself; `chain[i]` is the block at `checkpoint_height + i`.
    while checkpoint_height + len(chain) <= tip_height and len(chain) <= MAX_HEADERS:
        raw = fetch_header(base_url, checkpoint_height + len(chain))
        parent_internal = dsha256(chain[-1])
        if raw[4:36] != parent_internal:
            del chain[:]
            raise ValueError("chain changed under the watcher; reading it again")
        hdr_time = header_time(raw)
        if hdr_time > latest_allowed_time:
            del chain[:]
            raise ValueError(
                f"header timestamp {hdr_time} exceeds 2-hour future limit ({latest_allowed_time})"
            )
        if len(chain) >= 11:
            prev11 = sorted(header_time(h) for h in chain[-11:])
            if hdr_time <= prev11[5]:
                del chain[:]
                raise ValueError(
                    f"header timestamp {hdr_time} is not strictly greater than MTP-11 ({prev11[5]})"
                )
        chain.append(raw)
        hit = find_buried_crossing(checkpoint_height, chain, expected_crossing_hash)
        if hit is not None:
            return hit

    if len(chain) > MAX_HEADERS:
        del chain[:]
        raise ValueError(
            f"no buried crossing block within {MAX_HEADERS} headers of the checkpoint"
        )
    return None


def headers_done_file_ready(path: str) -> int | None:
    """Returns verified header count when `path` is a regular (non-symlink) `genesis_headers.bin`."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"refusing non-regular or symlink genesis headers path: {path}")
    min_bytes = 80 * (CONFIRMATIONS + 1)
    max_bytes = 80 * MAX_HEADERS
    if st.st_size % 80 == 0 and min_bytes <= st.st_size <= max_bytes:
        return st.st_size // 80
    return None


def submit_proof(cli_bin: str, node_addr: str, proof: bytes) -> tuple[int, str, str]:
    """Writes `proof` hex to an owner-only temporary file and invokes `xcr-cli unlock-genesis-headers`."""
    proof_path = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", suffix=".hex", delete=False, encoding="utf-8"
        ) as tmp:
            proof_path = tmp.name
            if os.name == "posix":
                os.chmod(proof_path, 0o600)
            tmp.write(proof.hex())
            tmp.flush()
        cmd = [
            cli_bin,
            "unlock-genesis-headers",
            "--node",
            node_addr,
            "--headers-file",
            proof_path,
        ]
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=CLI_TIMEOUT_SECS,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"xcr-cli timed out after {CLI_TIMEOUT_SECS}s"
    except OSError as exc:
        return 127, "", f"failed invoking {cli_bin}: {exc}"
    finally:
        if proof_path is not None:
            try:
                os.unlink(proof_path)
            except FileNotFoundError:
                pass


def main() -> int:
    if not ASCII_POS_INT_RE.fullmatch(CHECKPOINT_HEIGHT):
        print(
            "[WATCHER] set XCR_BTC_CHECKPOINT_HEIGHT to the positive decimal checkpoint height "
            "printed by `xcr-node genesis-status`",
            file=sys.stderr,
        )
        return 2
    if CHECKPOINT_HASH and not HEX_64_RE.fullmatch(CHECKPOINT_HASH):
        print(
            "[WATCHER] XCR_BTC_CHECKPOINT_HASH must be 64 lowercase hex characters",
            file=sys.stderr,
        )
        return 2
    if EXPECTED_CROSSING_HASH and not HEX_64_RE.fullmatch(EXPECTED_CROSSING_HASH):
        print(
            "[WATCHER] XCR_BTC_EXPECTED_CROSSING_HASH must be 64 lowercase hex characters",
            file=sys.stderr,
        )
        return 2
    try:
        node_addr = validate_node_addr(NODE_ADDR)
        esplora_bases = configured_esplora_bases()
    except ValueError as exc:
        print(f"[WATCHER] configuration error: {exc}", file=sys.stderr)
        return 2
    if not CLI_BIN or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in CLI_BIN):
        print("[WATCHER] XCR_CLI_BIN is empty or contains control characters", file=sys.stderr)
        return 2

    checkpoint_height = int(CHECKPOINT_HEIGHT)
    print(
        f"[WATCHER] Credits Mainnet Genesis Watcher armed for 2027-01-01T00:00:00Z "
        f"({MAINNET_GENESIS_UNIX}); Bitcoin checkpoint height {checkpoint_height}, "
        f"{CONFIRMATIONS} confirmations, max {MAX_HEADERS} headers -> {node_addr}",
        flush=True,
    )
    chains: dict[str, list[bytes]] = {name: [] for name, _ in esplora_bases}
    last_log = 0.0
    while True:
        try:
            done_headers = headers_done_file_ready(HEADERS_DONE_FILE)
        except ValueError as exc:
            print(f"[WATCHER] {exc}", file=sys.stderr, flush=True)
            return 2
        if done_headers is not None:
            print(
                f"[WATCHER] {HEADERS_DONE_FILE} ({done_headers} headers) is in place: the node "
                "has verified its genesis proof. Exiting.",
                flush=True,
            )
            return 0

        now = int(time.time())
        if now < MAINNET_GENESIS_UNIX:
            rem = MAINNET_GENESIS_UNIX - now
            if time.time() - last_log >= 3600 or last_log == 0.0:
                days = rem // 86400
                hours = (rem % 86400) // 3600
                print(
                    f"[WATCHER] Standby countdown: {days}d {hours}h ({rem}s) until 2027-01-01T00:00:00Z",
                    flush=True,
                )
                last_log = time.time()
            sleep_secs = 60 if rem > 120 else (2 if rem > 5 else 1)
            time.sleep(sleep_secs)
            continue

        submitted_any = False
        for name, base_url in esplora_bases:
            try:
                hit = build_chain(base_url, checkpoint_height, chains[name])
            except Exception as exc:
                print(
                    f"[WATCHER] {name}: {sanitize_log_text(str(exc), MAX_LOG_ERROR_CHARS)}",
                    flush=True,
                )
                continue
            if hit is None:
                continue

            submitted_any = True
            height, block_hash, proof = hit
            print(
                f"[WATCHER] {name}: BTC #{height} = {block_hash} is buried; "
                f"submitting {len(proof) // 80} headers",
                flush=True,
            )
            rc, stdout, stderr = submit_proof(CLI_BIN, node_addr, proof)
            if stdout:
                print(sanitize_log_text(stdout), flush=True)
            # The CLI exits 0 only when the node reports Epoch 0 unlocked on this block.
            if rc == 0:
                print("[WATCHER] Mainnet Epoch 0 is unlocked.", flush=True)
                return 0
            # Reset this source's cached chain on rejection and try the remaining Esplora
            # endpoints in the same round so one faulty/reorged source cannot starve delivery.
            chains[name].clear()
            print(
                f"[WATCHER] {name}: node rejected chain (rc={rc}); trying next source: "
                f"{sanitize_log_text(stderr, MAX_LOG_ERROR_CHARS)}",
                flush=True,
            )

        if not submitted_any:
            print(
                f"[WATCHER] 2027-01-01T00:00:00Z reached; waiting for the first block of 2027 "
                f"to have {CONFIRMATIONS} confirmations (about an hour)...",
                flush=True,
            )
        time.sleep(30)


if __name__ == "__main__":
    sys.exit(main())
