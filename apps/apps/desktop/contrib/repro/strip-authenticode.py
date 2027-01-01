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
## :=========--------#####-----------------#####--------=========:  Apache-2.0                    ##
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

"""Prints the build hash of release files: the SHA-256 of a file as it was built, before any
Authenticode signature was added (docs/REPRODUCIBLE_BUILDS.md).

    python3 contrib/repro/strip-authenticode.py [--write DIR] FILE...

Each line has the form of `sha256sum`: "<hash>  <file>", so the output can be compared with a
release's SHA256SUMS. A file that is not a Windows PE executable is hashed as it is. For a PE
file this removes the signature the way it was added: it validates COFF headers, all PE section
raw bounds, and strict 8-byte-aligned `WIN_CERTIFICATE` PKCS#7 SignedData DER framing (blocking
unhashed overlay smuggling), cuts the verified certificate table off the end, clears the header
entry that points at it, clears the PE checksum (which signing rewrites), and verifies 8-byte
alignment. Mirrors `xcr_wire_protocol::release_wire::unsigned_form` identically.

--write DIR also saves each file in that form under DIR, for a byte-by-byte comparison.

Standard library only, so it can be read in a few minutes and run without trusting anything this
project built. `xcr-release-verify --build-sums FILE...` computes the same hashes.
"""

import hashlib
import os
import struct
import sys

PE32_MAGIC = 0x10B
PE32_PLUS_MAGIC = 0x20B
SECURITY_DIRECTORY = 4
PE_SECTION_HEADER_BYTES = 40
WIN_CERT_HEADER_BYTES = 8
WIN_CERT_REVISION_2_0 = 0x0200
WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002


def _is_exact_der_sequence(der: bytes) -> bool:
    """True iff `der` is a single canonical ASN.1 DER SEQUENCE covering the exact slice."""
    if len(der) < 2 or der[0] != 0x30:
        return False
    len_byte = der[1]
    if len_byte < 0x80:
        header_len = 2
        content_len = len_byte
    else:
        count = len_byte & 0x7F
        # Reject indefinite length (0x80) and > 4-byte length octets.
        if count == 0 or count > 4 or 2 + count > len(der):
            return False
        len_bytes = der[2 : 2 + count]
        # Canonical DER forbids leading zero bytes in definite length encodings.
        if len_bytes[0] == 0:
            return False
        content_len = int.from_bytes(len_bytes, "big")
        # Lengths < 128 must use the short form.
        if content_len < 0x80:
            return False
        header_len = 2 + count
    return header_len + content_len == len(der)


def _validate_win_certificate_table(cert_table: bytes) -> bool:
    """Strictly validates one or more 8-byte-aligned WIN_CERTIFICATE PKCS#7 DER structures."""
    if len(cert_table) < WIN_CERT_HEADER_BYTES:
        return False
    pos = 0
    records = 0
    while pos < len(cert_table):
        if pos + WIN_CERT_HEADER_BYTES > len(cert_table):
            return False
        dw_length, w_revision, w_cert_type = struct.unpack_from("<IHH", cert_table, pos)
        if (
            dw_length < WIN_CERT_HEADER_BYTES
            or w_revision != WIN_CERT_REVISION_2_0
            or w_cert_type != WIN_CERT_TYPE_PKCS_SIGNED_DATA
        ):
            return False
        rec_end = pos + dw_length
        if rec_end > len(cert_table):
            return False
        der_body = cert_table[pos + WIN_CERT_HEADER_BYTES : rec_end]
        if not _is_exact_der_sequence(der_body):
            return False
        records += 1
        if rec_end == len(cert_table):
            pos = rec_end
            break
        aligned_len = (dw_length + 7) & ~7
        next_pos = pos + aligned_len
        if next_pos > len(cert_table):
            return False
        if any(b != 0 for b in cert_table[rec_end:next_pos]):
            return False
        pos = next_pos
    return records > 0 and pos == len(cert_table)


def unsigned_form(data: bytes) -> bytes:
    """The bytes of `data` without an Authenticode signature (unchanged if it isn't a PE file)."""
    if len(data) < 64 or data[:2] != b"MZ":
        return data
    (lfanew,) = struct.unpack_from("<I", data, 60)
    if lfanew + 4 > len(data) or data[lfanew : lfanew + 4] != b"PE\0\0":
        return data
    if lfanew + 24 > len(data):
        raise ValueError("truncated PE COFF header")
    (num_sections,) = struct.unpack_from("<H", data, lfanew + 6)
    (size_of_opt_header,) = struct.unpack_from("<H", data, lfanew + 20)
    opt = lfanew + 24
    opt_end = opt + size_of_opt_header
    if opt_end > len(data) or opt + 2 > opt_end:
        raise ValueError("invalid PE SizeOfOptionalHeader")
    (magic,) = struct.unpack_from("<H", data, opt)
    if magic == PE32_MAGIC:
        dirs = opt + 96
    elif magic == PE32_PLUS_MAGIC:
        dirs = opt + 112
    else:
        raise ValueError("unknown PE optional header")
    if dirs > opt_end:
        raise ValueError("PE optional header smaller than data directory base")
    (count,) = struct.unpack_from("<I", data, dirs - 4)
    dirs_end = dirs + count * 8
    if dirs_end > opt_end:
        raise ValueError("PE data directories exceed SizeOfOptionalHeader")
    if opt + 68 > opt_end:
        raise ValueError("PE optional header missing SizeOfHeaders/CheckSum")
    (size_of_headers,) = struct.unpack_from("<I", data, opt + 60)
    if size_of_headers > len(data):
        raise ValueError("PE SizeOfHeaders exceeds file length")
    sec_table_end = opt_end + num_sections * PE_SECTION_HEADER_BYTES
    if sec_table_end > len(data):
        raise ValueError("PE section table exceeds file length")

    max_raw_end = max(sec_table_end, size_of_headers)
    for i in range(num_sections):
        sec_off = opt_end + i * PE_SECTION_HEADER_BYTES
        raw_size, raw_ptr = struct.unpack_from("<II", data, sec_off + 16)
        if raw_size > 0:
            sec_end = raw_ptr + raw_size
            if sec_end > len(data):
                raise ValueError(f"PE section {i} raw data exceeds file length")
            if sec_end > max_raw_end:
                max_raw_end = sec_end

    out = bytearray(data)
    out[opt + 64 : opt + 68] = b"\0\0\0\0"  # CheckSum
    if count > SECURITY_DIRECTORY:
        sec = dirs + SECURITY_DIRECTORY * 8  # IMAGE_DIRECTORY_ENTRY_SECURITY
        if sec + 8 > opt_end:
            raise ValueError("PE security directory entry out of bounds")
        offset, size = struct.unpack_from("<II", data, sec)
        if size == 0:
            if offset != 0:
                raise ValueError("PE security directory has non-zero offset with zero size")
        else:
            if (
                size < WIN_CERT_HEADER_BYTES
                or offset % 8 != 0
                or offset < max_raw_end
                or offset + size != len(data)
                or not _validate_win_certificate_table(data[offset:])
            ):
                raise ValueError("invalid or non-trailing WIN_CERTIFICATE table")
            del out[offset:]
        out[sec : sec + 8] = b"\0" * 8
    if len(out) % 8 != 0:
        raise ValueError("PE image length is not 8-byte aligned")
    return bytes(out)


def main(argv):
    write = None
    files = []
    it = iter(argv)
    for arg in it:
        if arg == "--write":
            write = next(it, None)
            if write is None:
                sys.exit("--write needs a directory")
        elif arg in ("-h", "--help"):
            print(__doc__)
            return 0
        else:
            files.append(arg)
    if not files:
        sys.exit("usage: strip-authenticode.py [--write DIR] FILE...")
    status = 0
    for name in files:
        try:
            with open(name, "rb") as f:
                data = unsigned_form(f.read())
        except (OSError, ValueError, struct.error) as e:
            print(f"error: {name}: {e}", file=sys.stderr)
            status = 1
            continue
        if write:
            os.makedirs(write, exist_ok=True)
            with open(os.path.join(write, os.path.basename(name)), "wb") as f:
                f.write(data)
        print(f"{hashlib.sha256(data).hexdigest()}  {name}")
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
