"""NKDB v1 container inspect, decrypt, and lossless encrypt CLI."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import struct
import sys
import tempfile
import zlib
from dataclasses import dataclass
from pathlib import Path

from Crypto.Cipher import AES

MAGIC = b"NKDB"
SUPPORTED_VERSION = 1
MIN_SEGMENT_SIZE = 512
MAX_SEGMENT_SIZE = 1024 * 1024
MAX_SEGMENT_COUNT = 1_000_000


class NkdbError(RuntimeError):
    """Raised when an NKDB container fails format or round-trip validation."""


@dataclass(frozen=True)
class NkdbHeader:
    """Parsed NKDB header metadata."""

    version: int
    aes_key: bytes
    segment_size: int
    segment_count: int
    offset_width: int
    header_size: int
    file_size: int
    offsets: list[int]


def parse_nkdb(data: bytes) -> NkdbHeader:
    """Parse and validate an NKDB v1 container header and segment offset table."""
    if len(data) < 32:
        raise NkdbError("NKDB file is smaller than the 32-byte fixed header.")
    magic, version = struct.unpack_from(">4sI", data, 0)
    if magic != MAGIC:
        raise NkdbError(f"Invalid NKDB magic: {magic!r}")
    if version != SUPPORTED_VERSION:
        raise NkdbError(f"Unsupported NKDB version: {version}")
    aes_key = data[8:24]
    segment_size, segment_count = struct.unpack_from(">II", data, 24)
    if (
        segment_size < MIN_SEGMENT_SIZE
        or segment_size > MAX_SEGMENT_SIZE
        or (segment_size & (segment_size - 1)) != 0
    ):
        raise NkdbError(f"Invalid logical segment size: {segment_size}")
    if segment_count == 0 or segment_count > MAX_SEGMENT_COUNT:
        raise NkdbError(f"Invalid segment count: {segment_count}")

    offset_width = 5 if segment_size * segment_count > 0xFFFFFFFF else 4
    offset_count = segment_count + 1
    header_size = 32 + offset_width * offset_count
    if header_size > len(data):
        raise NkdbError("NKDB offset table exceeds file size.")

    offsets = [
        int.from_bytes(
            data[32 + i * offset_width : 32 + (i + 1) * offset_width], "big"
        )
        for i in range(offset_count)
    ]
    if offsets[0] != header_size:
        raise NkdbError(
            f"First offset {offsets[0]} does not match header size {header_size}."
        )
    if offsets[-1] != len(data):
        raise NkdbError(
            f"Final offset {offsets[-1]} does not match file size {len(data)}."
        )
    for i in range(segment_count):
        if offsets[i] >= offsets[i + 1]:
            raise NkdbError(f"Non-monotonic offsets at segment {i}.")

    return NkdbHeader(
        version=version,
        aes_key=aes_key,
        segment_size=segment_size,
        segment_count=segment_count,
        offset_width=offset_width,
        header_size=header_size,
        file_size=len(data),
        offsets=offsets,
    )


def _aes_ofb_xor(key: bytes, index: int, start_offset: int, payload: bytes) -> bytes:
    """Apply AES-OFB keystream matching NikkeCatalog/OFBStream."""
    iv = struct.pack("<II", index, start_offset & 0xFFFFFFFF) + b"\x00" * 8
    nblocks = (len(payload) + 15) // 16
    keystream = AES.new(key, AES.MODE_CBC, iv).encrypt(b"\x00" * (nblocks * 16))
    return bytes(a ^ b for a, b in zip(payload, keystream))


def _normalize_zlib_header(compressed: bytearray) -> None:
    if len(compressed) < 2 or (compressed[0] & 0x0F) != 8:
        raise NkdbError("Invalid zlib stream header.")
    flags = (compressed[1] & 0x20) | (2 << 6)
    header = (compressed[0] << 8) | flags
    flags += (31 - header % 31) % 31
    compressed[1] = flags


def _compress_segment(raw: bytes) -> bytes:
    comp = bytearray(zlib.compress(raw, level=9))
    _normalize_zlib_header(comp)
    return bytes(comp)


def decrypt_bytes(data: bytes) -> tuple[NkdbHeader, bytes]:
    """Decrypt an NKDB container into its raw payload bytes."""
    hdr = parse_nkdb(data)
    out = bytearray()
    for idx in range(hdr.segment_count):
        start, end = hdr.offsets[idx], hdr.offsets[idx + 1]
        comp = _aes_ofb_xor(hdr.aes_key, idx, start, data[start:end])
        try:
            dec = zlib.decompress(comp)
        except zlib.error as exc:
            raise NkdbError(f"Segment {idx} is not valid zlib: {exc}") from exc
        if len(dec) > hdr.segment_size:
            raise NkdbError(f"Segment {idx} exceeds logical segment size.")
        out.extend(dec)
    return hdr, bytes(out)


def encrypt_bytes(payload: bytes, template_data: bytes) -> tuple[bytes, dict[str, int]]:
    """Encrypt a SQLite payload into NKDB using parameters from template_data."""
    if not payload:
        raise NkdbError("Input payload is empty.")
    tmpl = parse_nkdb(template_data)
    seg_size = tmpl.segment_size
    seg_count = (len(payload) + seg_size - 1) // seg_size
    if seg_count > MAX_SEGMENT_COUNT:
        raise NkdbError(f"Segment count {seg_count} exceeds limit.")
    ow = 5 if seg_size * seg_count > 0xFFFFFFFF else 4
    hdr_size = 32 + ow * (seg_count + 1)

    offsets = [hdr_size]
    comp_segments: list[bytes] = []
    reused = 0
    recompressed = 0

    for idx in range(seg_count):
        chunk = payload[idx * seg_size : (idx + 1) * seg_size]
        comp: bytes | None = None
        if idx < tmpl.segment_count:
            ts, te = tmpl.offsets[idx], tmpl.offsets[idx + 1]
            tcomp = _aes_ofb_xor(tmpl.aes_key, idx, ts, template_data[ts:te])
            if zlib.decompress(tcomp) == chunk:
                comp = tcomp
                reused += 1
        if comp is None:
            comp = _compress_segment(chunk)
            recompressed += 1
        comp_segments.append(comp)
        offsets.append(offsets[-1] + len(comp))

    out = bytearray()
    out.extend(MAGIC)
    out.extend(struct.pack(">I", SUPPORTED_VERSION))
    out.extend(tmpl.aes_key)
    out.extend(struct.pack(">II", seg_size, seg_count))
    for off in offsets:
        out.extend(off.to_bytes(ow, "big"))
    for idx, comp in enumerate(comp_segments):
        out.extend(_aes_ofb_xor(tmpl.aes_key, idx, offsets[idx], comp))

    rebuilt = bytes(out)
    _, roundtrip = decrypt_bytes(rebuilt)
    if hashlib.sha256(roundtrip).digest() != hashlib.sha256(payload).digest():
        raise NkdbError("Lossless round-trip verification failed.")

    stats = {
        "segmentCount": seg_count,
        "offsetWidth": ow,
        "reusedSegments": reused,
        "recompressedSegments": recompressed,
        "inputBytes": len(payload),
        "encodedBytes": len(rebuilt),
    }
    return rebuilt, stats


def _atomic_write(target: Path, data: bytes, overwrite: bool) -> None:
    if target.exists() and not overwrite:
        raise FileExistsError(f"Output exists (use --overwrite): {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def _verify_sqlite(path: Path) -> None:
    with path.open("rb") as f:
        if f.read(16) != b"SQLite format 3\x00":
            raise NkdbError(f"Not a SQLite 3 file: {path}")
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        res = con.execute("PRAGMA integrity_check").fetchone()
        if not res or res[0] != "ok":
            raise NkdbError(f"SQLite integrity check failed: {res}")
    finally:
        con.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect, decrypt, and encrypt NKDB files.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ins = sub.add_parser("inspect")
    p_ins.add_argument("--input", required=True, type=Path)

    p_dec = sub.add_parser("decrypt")
    p_dec.add_argument("--input", required=True, type=Path)
    p_dec.add_argument("--output", required=True, type=Path)
    p_dec.add_argument("--overwrite", action="store_true")

    p_enc = sub.add_parser("encrypt")
    p_enc.add_argument("--input", required=True, type=Path)
    p_enc.add_argument("--template", required=True, type=Path)
    p_enc.add_argument("--output", required=True, type=Path)
    p_enc.add_argument("--overwrite", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "inspect":
        data = args.input.read_bytes()
        hdr = parse_nkdb(data)
        print(
            json.dumps(
                {
                    "ok": True,
                    "operation": "inspect",
                    "input": str(args.input),
                    "inputSha256": hashlib.sha256(data).hexdigest(),
                    "version": hdr.version,
                    "segmentSize": hdr.segment_size,
                    "segmentCount": hdr.segment_count,
                    "offsetWidth": hdr.offset_width,
                    "headerSize": hdr.header_size,
                    "fileSize": hdr.file_size,
                },
                indent=2,
            )
        )
        return 0

    if args.cmd == "decrypt":
        data = args.input.read_bytes()
        hdr, raw = decrypt_bytes(data)
        _atomic_write(args.output, raw, args.overwrite)
        print(
            json.dumps(
                {
                    "ok": True,
                    "operation": "decrypt",
                    "input": str(args.input),
                    "output": str(args.output),
                    "inputSha256": hashlib.sha256(data).hexdigest(),
                    "outputSha256": hashlib.sha256(raw).hexdigest(),
                    "decodedBytes": len(raw),
                    "segmentCount": hdr.segment_count,
                },
                indent=2,
            )
        )
        return 0

    if args.cmd == "encrypt":
        _verify_sqlite(args.input)
        payload = args.input.read_bytes()
        tmpl_data = args.template.read_bytes()
        rebuilt, stats = encrypt_bytes(payload, tmpl_data)
        _atomic_write(args.output, rebuilt, args.overwrite)
        print(
            json.dumps(
                {
                    "ok": True,
                    "operation": "encrypt",
                    "input": str(args.input),
                    "template": str(args.template),
                    "output": str(args.output),
                    "templateSha256": hashlib.sha256(tmpl_data).hexdigest(),
                    "outputSha256": hashlib.sha256(rebuilt).hexdigest(),
                    "byteExactToTemplate": rebuilt == tmpl_data,
                    **stats,
                },
                indent=2,
            )
        )
        return 0

    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        raise SystemExit(1)
