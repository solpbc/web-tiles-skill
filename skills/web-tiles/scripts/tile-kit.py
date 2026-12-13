#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 sol pbc

"""Zero-dependency DASL Web Tiles CLI (Python 3.10+ stdlib only).

Subcommands:
  init      Scaffold a new DASL Web Tile directory
  validate  Check a tile directory against DASL or locked-view rules
  pack      Build a deterministic CARv1 (.tile) archive
  inspect   Verify and summarize a .tile archive
  unpack    Verify and extract a .tile archive into a source directory
  icon      Generate a clean raster PNG icon using pure stdlib zlib
  preview   Serve a tile locally with DASL security headers and mock protocols
"""

from __future__ import annotations

import argparse
import base64
import binascii
import contextlib
import hashlib
import html
import http.server
import json
import math
import os
import queue
import re
import select
import shutil
import signal
import socketserver
import stat
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# ============================================================================
# Constants & Limits
# ============================================================================

DASL_CID_BYTES = 36
DASL_CID_STR_LEN = 59
CODEC_RAW = 0x55
CODEC_DRISL = 0x71

DEFAULT_MAX_MANIFEST_BYTES = 1_048_576  # 1 MiB
DEFAULT_MAX_RESOURCE_COUNT = 256
DEFAULT_MAX_ASSET_BYTES = 8 * 1024 * 1024  # 8 MiB
DEFAULT_MAX_TOTAL_BYTES = 32 * 1024 * 1024  # 32 MiB
LOCKED_MAX_RESOURCE_COUNT = 128
LOCKED_MAX_ASSET_BYTES = 1024 * 1024  # 1 MiB
LOCKED_MAX_TOTAL_BYTES = 4 * 1024 * 1024  # 4 MiB (counted per resource path)
DEFAULT_MAX_ICON_BYTES = 256 * 1024  # 256 KiB
DEFAULT_MAX_ICON_DIM = 1024
MAX_DRISL_DEPTH = 32
MAX_PATH_BYTES = 512
MAX_HEADER_VALUE_BYTES = 4096
MAX_ICON_COUNT = 16
LOCKED_PATH_RE = re.compile(r"\A[A-Za-z0-9/._~-]+\Z")

DASL_ALLOWED_HEADERS = frozenset(
    {
        "content-disposition",
        "content-language",
        "content-security-policy",
        "content-type",
        "link",
        "permissions-policy",
        "referrer-policy",
        "service-worker-allowed",
        "sourcemap",
        "speculation-rules",
        "supports-loading-mode",
        "x-content-type-options",
    }
)

LOCKED_ALLOWED_HEADERS = frozenset(
    {
        "content-disposition",
        "content-language",
        "content-security-policy",
        "content-type",
        "permissions-policy",
        "referrer-policy",
        "sourcemap",
        "speculation-rules",
        "x-content-type-options",
    }
)

RESERVED_PREFIX_LOWER = "/.well-known/web-tiles"
WASM_MAGIC = b"\x00asm\x01\x00\x00\x00"
WASM_API_RE = re.compile(
    r"(?<![A-Za-z0-9_$])WebAssembly\s*\.\s*"
    r"(?:instantiateStreaming|instantiate|compileStreaming|compile|validate|Module|Instance|Memory|Table|Global)"
    r"(?![A-Za-z0-9_$])"
)

HEX_COLOR_RE = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")
MIME_MAP = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
    ".woff2": "font/woff2",
    ".woff": "font/woff",
    ".ttf": "font/ttf",
    ".otf": "font/otf",
    ".txt": "text/plain; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
    ".xml": "application/xml; charset=utf-8",
    ".wasm": "application/wasm",
    ".mp3": "audio/mpeg",
    ".wav": "audio/wav",
    ".ogg": "audio/ogg",
    ".mp4": "video/mp4",
    ".webm": "video/webm",
    ".csv": "text/csv; charset=utf-8",
    ".map": "application/json; charset=utf-8",
}

TEXT_EXTENSIONS = frozenset(
    {".html", ".htm", ".css", ".js", ".mjs", ".json", ".svg", ".txt", ".md", ".xml", ".csv"}
)
SIZING_FIT_VALUES = frozenset({"none", "width", "height", "both"})


class TileKitError(Exception):
    """Structured error carrying a machine-readable reason code."""

    def __init__(self, code: str, message: str, path: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.path = path


# ============================================================================
# DASL CIDv1
# ============================================================================


@dataclass(frozen=True)
class CidLink:
    """Wrapper representing a validated 36-byte DASL CIDv1 for CBOR Tag 42."""

    raw: bytes

    def __post_init__(self) -> None:
        validate_cid_bytes(self.raw)

    @property
    def codec(self) -> int:
        return self.raw[1]

    def to_string(self) -> str:
        return "b" + base64.b32encode(self.raw).decode("ascii").rstrip("=").lower()


def validate_cid_bytes(raw: bytes) -> None:
    if len(raw) != DASL_CID_BYTES:
        raise TileKitError("invalid_drisl", f"CID must be {DASL_CID_BYTES} bytes, got {len(raw)}")
    if raw[0] != 0x01 or raw[1] not in (CODEC_RAW, CODEC_DRISL) or raw[2] != 0x12 or raw[3] != 0x20:
        raise TileKitError(
            "invalid_drisl", "CID is not a DASL CIDv1 (raw 0x55 or drisl 0x71, sha2-256)"
        )


def parse_cid_str(text: str, expected_codec: int | None = None) -> CidLink:
    if not isinstance(text, str) or len(text) != DASL_CID_STR_LEN or not text.startswith("b"):
        raise TileKitError("invalid_drisl", "invalid DASL CID string length or multibase prefix")
    body = text[1:]
    if not all(("a" <= ch <= "z") or ("2" <= ch <= "7") for ch in body):
        raise TileKitError(
            "invalid_drisl", "DASL CID string must be lowercase RFC 4648 base32 without padding"
        )
    pad_len = (-len(body)) % 8
    try:
        raw = base64.b32decode(body.upper() + ("=" * pad_len))
    except binascii.Error as exc:
        raise TileKitError("invalid_drisl", "invalid base32 CID encoding") from exc
    # Reject non-canonical trailing pad bits in base32
    reencoded = base64.b32encode(raw).decode("ascii").rstrip("=").lower()
    if reencoded != body:
        raise TileKitError("invalid_drisl", "non-canonical base32 CID trailing bits")
    link = CidLink(raw)
    if expected_codec is not None and link.codec != expected_codec:
        raise TileKitError("invalid_drisl", f"unexpected CID codec 0x{link.codec:02x}")
    return link


def compute_cid(codec: int, data: bytes) -> CidLink:
    digest = hashlib.sha256(data).digest()
    return CidLink(bytes([0x01, codec, 0x12, 0x20]) + digest)


def raw_cid(data: bytes) -> CidLink:
    return compute_cid(CODEC_RAW, data)


def drisl_cid(data: bytes) -> CidLink:
    return compute_cid(CODEC_DRISL, data)


# ============================================================================
# Strict DRISL (RFC 8949 core deterministic CBOR + Tag 42)
# ============================================================================


def _encode_cbor_uint(major: int, n: int, out: bytearray) -> None:
    if n < 0:
        raise TileKitError("invalid_drisl", "negative argument in unsigned CBOR head")
    prefix = major << 5
    if n < 24:
        out.append(prefix | n)
    elif n <= 0xFF:
        out.append(prefix | 24)
        out.append(n)
    elif n <= 0xFFFF:
        out.append(prefix | 25)
        out.extend(struct.pack(">H", n))
    elif n <= 0xFFFFFFFF:
        out.append(prefix | 26)
        out.extend(struct.pack(">I", n))
    elif n <= 0xFFFFFFFFFFFFFFFF:
        out.append(prefix | 27)
        out.extend(struct.pack(">Q", n))
    else:
        raise TileKitError("invalid_drisl", "CBOR integer exceeds 64-bit unsigned range")


def _encode_drisl_item(value: Any, out: bytearray, depth: int) -> None:
    if depth > MAX_DRISL_DEPTH:
        raise TileKitError("invalid_drisl", "DRISL nesting depth exceeded")
    if value is None:
        out.append(0xF6)
    elif isinstance(value, bool):
        out.append(0xF5 if value else 0xF4)
    elif isinstance(value, int):
        if value >= 0:
            _encode_cbor_uint(0, value, out)
        else:
            _encode_cbor_uint(1, -1 - value, out)
    elif isinstance(value, float):
        if not math.isfinite(value) or (value == 0.0 and math.copysign(1.0, value) < 0):
            raise TileKitError("invalid_drisl", "forbidden float (NaN, Inf, or -0.0) in DRISL")
        out.append(0xFB)
        out.extend(struct.pack(">d", value))
    elif isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        _encode_cbor_uint(2, len(raw), out)
        out.extend(raw)
    elif isinstance(value, str):
        raw = value.encode("utf-8")
        _encode_cbor_uint(3, len(raw), out)
        out.extend(raw)
    elif isinstance(value, CidLink):
        _encode_cbor_uint(6, 42, out)
        payload = b"\x00" + value.raw
        _encode_cbor_uint(2, len(payload), out)
        out.extend(payload)
    elif isinstance(value, list):
        _encode_cbor_uint(4, len(value), out)
        for item in value:
            _encode_drisl_item(item, out, depth + 1)
    elif isinstance(value, dict):
        encoded_keys: list[tuple[bytes, str, Any]] = []
        for k, v in value.items():
            if not isinstance(k, str):
                raise TileKitError("invalid_drisl", "DRISL map keys must be strings")
            encoded_keys.append((k.encode("utf-8"), k, v))
        # RFC 8949 / DAG-CBOR canonical key order: UTF-8 byte length first, then raw bytes.
        encoded_keys.sort(key=lambda item: (len(item[0]), item[0]))
        _encode_cbor_uint(5, len(encoded_keys), out)
        for key_bytes, _, v in encoded_keys:
            _encode_cbor_uint(3, len(key_bytes), out)
            out.extend(key_bytes)
            _encode_drisl_item(v, out, depth + 1)
    else:
        raise TileKitError("invalid_drisl", f"unsupported DRISL type: {type(value).__name__}")


def encode_drisl(value: Any, max_bytes: int = DEFAULT_MAX_MANIFEST_BYTES) -> bytes:
    out = bytearray()
    _encode_drisl_item(value, out, 0)
    data = bytes(out)
    if len(data) > max_bytes:
        raise TileKitError("package_too_large", f"manifest exceeds {max_bytes} bytes")
    return data


class _DrislDecoder:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def _read_byte(self) -> int:
        if self.pos >= len(self.data):
            raise TileKitError("invalid_drisl", "truncated CBOR input")
        b = self.data[self.pos]
        self.pos += 1
        return b

    def _read_exact(self, length: int) -> bytes:
        end = self.pos + length
        if end > len(self.data):
            raise TileKitError("invalid_drisl", "truncated CBOR slice")
        chunk = self.data[self.pos : end]
        self.pos = end
        return chunk

    def _read_arg(self, addl: int) -> int:
        if addl < 24:
            return addl
        if addl == 24:
            v = self._read_byte()
            if v < 24:
                raise TileKitError("invalid_drisl", "non-minimal 1-byte CBOR integer")
            return v
        if addl == 25:
            v = struct.unpack(">H", self._read_exact(2))[0]
            if v <= 0xFF:
                raise TileKitError("invalid_drisl", "non-minimal 2-byte CBOR integer")
            return v
        if addl == 26:
            v = struct.unpack(">I", self._read_exact(4))[0]
            if v <= 0xFFFF:
                raise TileKitError("invalid_drisl", "non-minimal 4-byte CBOR integer")
            return v
        if addl == 27:
            v = struct.unpack(">Q", self._read_exact(8))[0]
            if v <= 0xFFFFFFFF:
                raise TileKitError("invalid_drisl", "non-minimal 8-byte CBOR integer")
            return v
        raise TileKitError("invalid_drisl", "indefinite or reserved CBOR additional info")

    def decode_item(self, depth: int = 0) -> Any:
        if depth > MAX_DRISL_DEPTH:
            raise TileKitError("invalid_drisl", "CBOR nesting depth exceeded")
        head = self._read_byte()
        major = head >> 5
        addl = head & 0x1F
        if major == 0:
            return self._read_arg(addl)
        if major == 1:
            return -1 - self._read_arg(addl)
        if major == 2:
            length = self._read_arg(addl)
            return self._read_exact(length)
        if major == 3:
            length = self._read_arg(addl)
            raw = self._read_exact(length)
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise TileKitError("invalid_drisl", "invalid UTF-8 in CBOR text") from exc
        if major == 4:
            count = self._read_arg(addl)
            return [self.decode_item(depth + 1) for _ in range(count)]
        if major == 5:
            count = self._read_arg(addl)
            result: dict[str, Any] = {}
            prev_key_bytes: bytes | None = None
            for _ in range(count):
                khead = self._read_byte()
                if (khead >> 5) != 3:
                    raise TileKitError("invalid_drisl", "DRISL map keys must be text strings")
                klen = self._read_arg(khead & 0x1F)
                kbytes = self._read_exact(klen)
                try:
                    kstr = kbytes.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise TileKitError("invalid_drisl", "invalid UTF-8 map key") from exc
                if prev_key_bytes is not None and (len(prev_key_bytes), prev_key_bytes) >= (
                    len(kbytes),
                    kbytes,
                ):
                    raise TileKitError(
                        "invalid_drisl",
                        "DRISL map keys must be unique and sorted in deterministic order",
                    )
                prev_key_bytes = kbytes
                result[kstr] = self.decode_item(depth + 1)
            return result
        if major == 6:
            tag = self._read_arg(addl)
            if tag != 42:
                raise TileKitError(
                    "invalid_drisl", f"forbidden CBOR tag {tag}; only tag 42 is allowed"
                )
            bhead = self._read_byte()
            if (bhead >> 5) != 2:
                raise TileKitError("invalid_drisl", "CBOR tag 42 payload must be a byte string")
            blen = self._read_arg(bhead & 0x1F)
            if blen != DASL_CID_BYTES + 1:
                raise TileKitError(
                    "invalid_drisl", "CBOR tag 42 CID must be 37 bytes (0x00 + 36-byte CIDv1)"
                )
            payload = self._read_exact(blen)
            if payload[0] != 0x00:
                raise TileKitError(
                    "invalid_drisl", "CBOR tag 42 payload must start with 0x00 multibase prefix"
                )
            return CidLink(payload[1:])
        if major == 7:
            if addl == 20:
                return False
            if addl == 21:
                return True
            if addl == 22:
                return None
            if addl == 27:
                val = struct.unpack(">d", self._read_exact(8))[0]
                if not math.isfinite(val) or (val == 0.0 and math.copysign(1.0, val) < 0):
                    raise TileKitError(
                        "invalid_drisl", "forbidden float64 (NaN, Inf, or -0.0) in DRISL"
                    )
                return val
            raise TileKitError(
                "invalid_drisl", "forbidden CBOR simple value or non-float64 float in DRISL"
            )
        raise TileKitError("invalid_drisl", f"unknown CBOR major type {major}")


def decode_drisl(data: bytes, max_bytes: int = DEFAULT_MAX_MANIFEST_BYTES) -> Any:
    if not data:
        raise TileKitError("invalid_drisl", "empty DRISL payload")
    if len(data) > max_bytes:
        raise TileKitError("package_too_large", f"manifest exceeds {max_bytes} bytes")
    dec = _DrislDecoder(data)
    val = dec.decode_item(0)
    if dec.pos != len(data):
        raise TileKitError("invalid_drisl", "trailing bytes after DRISL value")
    return val


# ============================================================================
# CARv1 (.tile) Encoding & Decoding
# ============================================================================


def encode_uvarint(value: int) -> bytes:
    if value < 0:
        raise TileKitError("invalid_car", "varint cannot be negative")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            byte |= 0x80
        out.append(byte)
        if not value:
            break
    return bytes(out)


def read_uvarint(data: bytes, pos: int) -> tuple[int, int]:
    value = 0
    for i in range(9):
        if pos >= len(data):
            raise TileKitError("invalid_car", "truncated varint")
        b = data[pos]
        pos += 1
        if i > 0 and b == 0:
            raise TileKitError("invalid_car", "overlong non-minimal varint")
        value |= (b & 0x7F) << (i * 7)
        if (b & 0x80) == 0:
            return value, pos
    raise TileKitError("invalid_car", "varint exceeds 9 bytes")


def encode_car_v1(header_drisl: bytes, ordered_blocks: list[tuple[CidLink, bytes]]) -> bytes:
    out = bytearray()
    out.extend(encode_uvarint(len(header_drisl)))
    out.extend(header_drisl)
    seen: set[bytes] = set()
    for cid, payload in ordered_blocks:
        if cid.raw in seen:
            continue
        seen.add(cid.raw)
        out.extend(encode_uvarint(DASL_CID_BYTES + len(payload)))
        out.extend(cid.raw)
        out.extend(payload)
    return bytes(out)


@dataclass
class ParsedCar:
    manifest_cid: CidLink
    manifest_bytes: bytes
    manifest: dict[str, Any]
    inline_header: bool
    raw_blocks: dict[CidLink, bytes]


def parse_car_v1(
    data: bytes,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_asset_bytes: int = DEFAULT_MAX_ASSET_BYTES,
    max_manifest_bytes: int = DEFAULT_MAX_MANIFEST_BYTES,
    max_blocks: int = DEFAULT_MAX_RESOURCE_COUNT * 2,
) -> ParsedCar:
    if not data:
        raise TileKitError("invalid_car", "empty .tile file")
    header_len, pos = read_uvarint(data, 0)
    if header_len == 0:
        raise TileKitError("invalid_car", "zero-length CAR header")
    if header_len > max_manifest_bytes:
        raise TileKitError("package_too_large", f"CAR header exceeds {max_manifest_bytes} bytes")
    if pos + header_len > len(data):
        raise TileKitError("invalid_car", "truncated CAR header")
    header_bytes = data[pos : pos + header_len]
    pos += header_len

    header_obj = decode_drisl(header_bytes, max_manifest_bytes)
    if not isinstance(header_obj, dict):
        raise TileKitError("invalid_car", "CAR header must be a DRISL map")
    if type(header_obj.get("version")) is not int or header_obj.get("version") != 1:
        raise TileKitError("invalid_car", "CAR header must declare integer version == 1")
    roots = header_obj.get("roots")
    if not isinstance(roots, list):
        raise TileKitError("invalid_car", "CAR header must declare a roots array")

    root_manifest_cid: CidLink | None = None
    if len(roots) == 0:
        root_manifest_cid = None
    elif len(roots) == 1 and isinstance(roots[0], CidLink):
        if roots[0].codec != CODEC_DRISL:
            raise TileKitError("invalid_car", "CAR root manifest CID must use DRISL codec 0x71")
        root_manifest_cid = roots[0]
    else:
        raise TileKitError("invalid_car", "CAR roots must contain 0 or 1 DRISL CID")

    seen_cids: set[CidLink] = set()
    raw_blocks: dict[CidLink, bytes] = {}
    root_block_bytes: bytes | None = None
    running_raw_total = 0

    while pos < len(data):
        if len(seen_cids) >= max_blocks:
            raise TileKitError("too_many_resources", f"CAR block count exceeds cap of {max_blocks}")
        sec_len, pos = read_uvarint(data, pos)
        if sec_len < DASL_CID_BYTES:
            raise TileKitError("invalid_car", "CAR block shorter than 36-byte DASL CID")
        data_len = sec_len - DASL_CID_BYTES
        if data_len > max_asset_bytes:
            raise TileKitError("asset_too_large", f"resource exceeds {max_asset_bytes} bytes")
        if pos + sec_len > len(data):
            raise TileKitError("invalid_car", "truncated CAR block")
        cid_slice = data[pos : pos + DASL_CID_BYTES]
        payload = data[pos + DASL_CID_BYTES : pos + sec_len]
        pos += sec_len

        declared_cid = CidLink(cid_slice)
        if declared_cid in seen_cids:
            raise TileKitError("invalid_car", "duplicate block CID in CAR file")
        seen_cids.add(declared_cid)

        if declared_cid.codec == CODEC_RAW:
            running_raw_total += data_len
            if running_raw_total > max_total_bytes:
                raise TileKitError(
                    "package_too_large", f"total unique resource bytes exceed {max_total_bytes}"
                )
            actual = raw_cid(payload)
            if actual != declared_cid:
                raise TileKitError(
                    "cid_mismatch", f"block checksum mismatch for {declared_cid.to_string()}"
                )
            raw_blocks[declared_cid] = payload
        else:
            if root_manifest_cid != declared_cid:
                raise TileKitError("unreferenced_block", "unexpected DRISL block in CAR file")
            if data_len > max_manifest_bytes:
                raise TileKitError(
                    "package_too_large", f"manifest block exceeds {max_manifest_bytes} bytes"
                )
            if drisl_cid(payload) != declared_cid:
                raise TileKitError("manifest_cid_mismatch", "manifest block checksum mismatch")
            root_block_bytes = payload

    if root_manifest_cid is None:
        return ParsedCar(
            manifest_cid=drisl_cid(header_bytes),
            manifest_bytes=header_bytes,
            manifest=header_obj,
            inline_header=True,
            raw_blocks=raw_blocks,
        )
    if root_block_bytes is None:
        raise TileKitError("invalid_car", "CAR header references a missing root manifest block")
    manifest_obj = decode_drisl(root_block_bytes, max_manifest_bytes)
    if not isinstance(manifest_obj, dict):
        raise TileKitError("invalid_drisl", "manifest must be a DRISL map")
    return ParsedCar(
        manifest_cid=root_manifest_cid,
        manifest_bytes=root_block_bytes,
        manifest=manifest_obj,
        inline_header=False,
        raw_blocks=raw_blocks,
    )


# ============================================================================
# Image Inspection & Pure-Stdlib PNG Generator
# ============================================================================


def inspect_raster_image(data: bytes) -> tuple[str, int, int] | None:
    """Return (mime, width, height) for PNG, JPEG, or WebP, else None."""
    if len(data) >= 24 and data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR":
        w, h = struct.unpack(">II", data[16:24])
        if w > 0 and h > 0:
            return ("image/png", w, h)
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        if len(data) >= 30 and data[12:16] == b"VP8X":
            w = 1 + int.from_bytes(data[24:27], "little")
            h = 1 + int.from_bytes(data[27:30], "little")
            return ("image/webp", w, h)
        if len(data) >= 30 and data[12:16] == b"VP8 " and data[23:26] == b"\x9d\x01\x2a":
            w = struct.unpack("<H", data[26:28])[0] & 0x3FFF
            h = struct.unpack("<H", data[28:30])[0] & 0x3FFF
            return ("image/webp", w, h)
        if len(data) >= 25 and data[12:16] == b"VP8L" and data[20] == 0x2F:
            bits = struct.unpack("<I", data[21:25])[0]
            w = (bits & 0x3FFF) + 1
            h = ((bits >> 14) & 0x3FFF) + 1
            return ("image/webp", w, h)
    if len(data) >= 4 and data[:2] == b"\xff\xd8":
        i = 2
        while i + 4 < len(data):
            if data[i] != 0xFF:
                i += 1
                continue
            while i < len(data) and data[i] == 0xFF:
                i += 1
            if i >= len(data):
                break
            marker = data[i]
            i += 1
            if marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
                continue
            if i + 2 > len(data):
                break
            seg_len = struct.unpack(">H", data[i : i + 2])[0]
            if seg_len < 2 or i + seg_len > len(data):
                break
            if marker in (
                0xC0,
                0xC1,
                0xC2,
                0xC3,
                0xC5,
                0xC6,
                0xC7,
                0xC9,
                0xCA,
                0xCB,
                0xCD,
                0xCE,
                0xCF,
            ):
                if i + 7 <= len(data):
                    h, w = struct.unpack(">HH", data[i + 3 : i + 7])
                    if w > 0 and h > 0:
                        return ("image/jpeg", w, h)
                break
            i += seg_len
    return None


# Minimal 5x7 uppercase/digit bitmap font for pure-stdlib PNG icon labels
_FONT_5X7: dict[str, tuple[str, ...]] = {
    "A": ("01110", "10001", "10001", "11111", "10001", "10001", "10001"),
    "B": ("11110", "10001", "10001", "11110", "10001", "10001", "11110"),
    "C": ("01110", "10001", "10000", "10000", "10000", "10001", "01110"),
    "D": ("11110", "10001", "10001", "10001", "10001", "10001", "11110"),
    "E": ("11111", "10000", "10000", "11110", "10000", "10000", "11111"),
    "F": ("11111", "10000", "10000", "11110", "10000", "10000", "10000"),
    "G": ("01110", "10001", "10000", "10111", "10001", "10001", "01110"),
    "H": ("10001", "10001", "10001", "11111", "10001", "10001", "10001"),
    "I": ("01110", "00100", "00100", "00100", "00100", "00100", "01110"),
    "J": ("00111", "00010", "00010", "00010", "10010", "10010", "01100"),
    "K": ("10001", "10010", "10100", "11000", "10100", "10010", "10001"),
    "L": ("10000", "10000", "10000", "10000", "10000", "10000", "11111"),
    "M": ("10001", "11011", "10101", "10101", "10001", "10001", "10001"),
    "N": ("10001", "11001", "10101", "10011", "10001", "10001", "10001"),
    "O": ("01110", "10001", "10001", "10001", "10001", "10001", "01110"),
    "P": ("11110", "10001", "10001", "11110", "10000", "10000", "10000"),
    "Q": ("01110", "10001", "10001", "10001", "10101", "10010", "01101"),
    "R": ("11110", "10001", "10001", "11110", "10100", "10010", "10001"),
    "S": ("01111", "10000", "10000", "01110", "00001", "00001", "11110"),
    "T": ("11111", "00100", "00100", "00100", "00100", "00100", "00100"),
    "U": ("10001", "10001", "10001", "10001", "10001", "10001", "01110"),
    "V": ("10001", "10001", "10001", "10001", "10001", "01010", "00100"),
    "W": ("10001", "10001", "10001", "10101", "10101", "11011", "10001"),
    "X": ("10001", "10001", "01010", "00100", "01010", "10001", "10001"),
    "Y": ("10001", "10001", "01010", "00100", "00100", "00100", "00100"),
    "Z": ("11111", "00001", "00010", "00100", "01000", "10000", "11111"),
    "0": ("01110", "10001", "10011", "10101", "11001", "10001", "01110"),
    "1": ("00100", "01100", "00100", "00100", "00100", "00100", "01110"),
    "2": ("01110", "10001", "00001", "00110", "01000", "10000", "11111"),
    "3": ("11110", "00001", "00001", "01110", "00001", "00001", "11110"),
    "4": ("00010", "00110", "01010", "10010", "11111", "00010", "00010"),
    "5": ("11111", "10000", "11110", "00001", "00001", "10001", "01110"),
    "6": ("01110", "10000", "11110", "10001", "10001", "10001", "01110"),
    "7": ("11111", "00001", "00010", "00100", "01000", "01000", "01000"),
    "8": ("01110", "10001", "10001", "01110", "10001", "10001", "01110"),
    "9": ("01110", "10001", "10001", "01111", "00001", "00001", "01110"),
    "-": ("00000", "00000", "00000", "11111", "00000", "00000", "00000"),
    "+": ("00000", "00100", "00100", "11111", "00100", "00100", "00000"),
    "?": ("01110", "10001", "00001", "00110", "00100", "00000", "00100"),
}


def _parse_hex_rgb(color: str) -> tuple[int, int, int]:
    c = color.strip()
    if not HEX_COLOR_RE.match(c):
        raise TileKitError(
            "invalid_color", f"invalid hex color '{color}' (expected #RGB or #RRGGBB)"
        )
    h = c[1:]
    if len(h) == 3:
        h = "".join(ch * 2 for ch in h)
    return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16))


def _png_chunk(tag: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)


def render_icon_png(
    size: int = 128,
    bg_hex: str = "#1D4ED8",
    fg_hex: str = "#FFFFFF",
    text: str | None = None,
    shape: str = "grid",
) -> bytes:
    if size < 32 or size > 1024:
        raise TileKitError("invalid_icon", "icon size must be between 32 and 1024 pixels")
    br, bg_c, bb = _parse_hex_rgb(bg_hex)
    fr, fg_c, fb = _parse_hex_rgb(fg_hex)
    radius = size * 0.22
    # Slightly darker gradient tint at bottom for clean polish
    br2 = max(0, int(br * 0.82))
    bg2 = max(0, int(bg_c * 0.82))
    bb2 = max(0, int(bb * 0.82))

    # Build pixel grid (RGBA)
    buf = bytearray(size * size * 4)

    def set_px(x: int, y: int, r: int, g: int, b: int, a: int) -> None:
        if 0 <= x < size and 0 <= y < size:
            idx = (y * size + x) * 4
            buf[idx] = r
            buf[idx + 1] = g
            buf[idx + 2] = b
            buf[idx + 3] = a

    for y in range(size):
        t = y / max(1, size - 1)
        cr = int(br + (br2 - br) * t)
        cg = int(bg_c + (bg2 - bg_c) * t)
        cb = int(bb + (bb2 - bb) * t)
        for x in range(size):
            # Rounded-square signed distance
            cx = min(max(x + 0.5, radius), size - radius)
            cy = min(max(y + 0.5, radius), size - radius)
            dist = math.hypot((x + 0.5) - cx, (y + 0.5) - cy)
            if dist <= radius - 0.5:
                alpha = 255
            elif dist < radius + 0.5:
                alpha = int(max(0.0, min(1.0, (radius + 0.5 - dist))) * 255)
            else:
                alpha = 0
            if alpha:
                set_px(x, y, cr, cg, cb, alpha)

    clean_text = (text or "").strip().upper()[:3]
    if clean_text:
        glyphs = [_FONT_5X7.get(ch, _FONT_5X7["?"]) for ch in clean_text]
        cols = len(glyphs) * 5 + (len(glyphs) - 1) * 1
        rows = 7
        scale = max(1, int(min((size * 0.62) / cols, (size * 0.56) / rows)))
        total_w = cols * scale
        total_h = rows * scale
        ox = (size - total_w) // 2
        oy = (size - total_h) // 2
        for gi, glyph in enumerate(glyphs):
            gx = ox + gi * 6 * scale
            for r_i, row_bits in enumerate(glyph):
                for c_i, bit in enumerate(row_bits):
                    if bit == "1":
                        for dy in range(scale):
                            for dx in range(scale):
                                set_px(
                                    gx + c_i * scale + dx, oy + r_i * scale + dy, fr, fg_c, fb, 255
                                )
    elif shape == "circle":
        r_outer = size * 0.28
        mid = size / 2.0
        for y in range(size):
            for x in range(size):
                d = math.hypot(x + 0.5 - mid, y + 0.5 - mid)
                if d <= r_outer - 0.5:
                    set_px(x, y, fr, fg_c, fb, 255)
                elif d < r_outer + 0.5:
                    k = max(0.0, min(1.0, r_outer + 0.5 - d))
                    idx = (y * size + x) * 4
                    buf[idx] = int(fr * k + buf[idx] * (1.0 - k))
                    buf[idx + 1] = int(fg_c * k + buf[idx + 1] * (1.0 - k))
                    buf[idx + 2] = int(fb * k + buf[idx + 2] * (1.0 - k))
    else:
        # Clean 2x2 tile mosaic mark
        pad = int(size * 0.22)
        gap = max(2, int(size * 0.08))
        cell = (size - 2 * pad - gap) // 2
        coords = [
            (pad, pad, 255),
            (pad + cell + gap, pad, 200),
            (pad, pad + cell + gap, 200),
            (pad + cell + gap, pad + cell + gap, 255),
        ]
        for bx, by, a in coords:
            for y in range(by, by + cell):
                for x in range(bx, bx + cell):
                    # Alpha blend fg over existing bg
                    idx = (y * size + x) * 4
                    k = a / 255.0
                    buf[idx] = int(fr * k + buf[idx] * (1 - k))
                    buf[idx + 1] = int(fg_c * k + buf[idx + 1] * (1 - k))
                    buf[idx + 2] = int(fb * k + buf[idx + 2] * (1 - k))

    raw_rows = bytearray()
    stride = size * 4
    for y in range(size):
        raw_rows.append(0)  # Filter type 0 (None)
        raw_rows.extend(buf[y * stride : (y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    compressed = zlib.compress(bytes(raw_rows), level=9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", compressed)
        + _png_chunk(b"IEND", b"")
    )


# ============================================================================
# Path, Header & Directory Loading
# ============================================================================


def guess_content_type(file_path: Path) -> str:
    ext = file_path.suffix.lower()
    return MIME_MAP.get(ext, "application/octet-stream")


def media_type_essence(content_type: str) -> str:
    return content_type.split(";", 1)[0].strip().lower()


def validate_resource_path(path: str, *, locked: bool = False) -> tuple[str, str] | None:
    """Return (code, message) if invalid, else None."""
    encoded = path.encode("utf-8")
    if not path or len(encoded) > MAX_PATH_BYTES or not path.startswith("/"):
        return (
            "invalid_path",
            f"resource path '{path}' must start with '/' and be 1..={MAX_PATH_BYTES} bytes",
        )
    if locked:
        if not LOCKED_PATH_RE.fullmatch(path):
            return (
                "invalid_path",
                f"resource path '{path}' may use only ASCII [A-Za-z0-9/._~-] in locked profile",
            )
    elif any(b <= 0x1F or b == 0x7F or b in (ord("\\"), ord("?"), ord("#")) for b in encoded):
        return ("invalid_path", f"resource path '{path}' contains forbidden characters")
    if len(path) > 1 and path.endswith("/"):
        return ("invalid_path", f"non-root resource path '{path}' must not end with '/'")
    if "//" in path:
        return ("invalid_path", f"resource path '{path}' must not contain '//'")
    for seg in path[1:].split("/"):
        if seg in (".", ".."):
            return ("invalid_path", f"resource path '{path}' must not contain '.' or '..' segments")
    lower = path.lower()
    if lower == RESERVED_PREFIX_LOWER or lower.startswith(RESERVED_PREFIX_LOWER + "/"):
        return (
            "reserved_path",
            f"path '{path}' falls under reserved host prefix '{RESERVED_PREFIX_LOWER}/'",
        )
    return None


def csp_has_reporting(csp: str) -> bool:
    for policy in csp.split(","):
        for directive in policy.split(";"):
            tokens = directive.strip().split()
            if tokens and tokens[0].lower() in ("report-uri", "report-to"):
                return True
    return False


def _rel_to_resource_key(rel_posix: str) -> str:
    if rel_posix == "index.html":
        return "/"
    return "/" + rel_posix


@dataclass
class LoadedFile:
    resource_path: str
    rel_file: str
    abs_path: Path
    data: bytes
    content_type: str
    headers: dict[str, str]


@dataclass
class LoadedTileDir:
    root: Path
    manifest: dict[str, Any]
    files: list[LoadedFile]
    left_out: list[dict[str, str]]
    has_git: bool


def load_tile_directory(
    dir_path: Path,
    *,
    exclude_path: Path | None = None,
    allow_git: bool = True,
) -> LoadedTileDir:
    root = dir_path.resolve()
    if not root.is_dir():
        raise TileKitError("missing_directory", f"tile directory does not exist: {dir_path}")
    has_git = (root / ".git").exists()
    if has_git and not allow_git:
        raise TileKitError(
            "git_directory",
            f"'{dir_path}' contains a .git directory; pass a clean tile directory or use --force",
        )
    manifest_file = root / "manifest.json"
    if manifest_file.is_symlink():
        raise TileKitError("invalid_manifest", "manifest.json must not be a symbolic link")
    if not manifest_file.is_file():
        raise TileKitError("missing_manifest", "manifest.json is required at the tile root")
    try:
        st_m = manifest_file.lstat()
        if not stat.S_ISREG(st_m.st_mode) or st_m.st_size > DEFAULT_MAX_MANIFEST_BYTES * 2:
            raise TileKitError("invalid_manifest", "manifest.json is not a regular readable file")
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    except TileKitError:
        raise
    except (OSError, json.JSONDecodeError) as exc:
        raise TileKitError("invalid_manifest", f"failed to parse manifest.json: {exc}") from exc
    if not isinstance(manifest, dict):
        raise TileKitError("invalid_manifest", "manifest.json must be a JSON object")

    declared_res = manifest.get("resources")
    if declared_res is not None and not isinstance(declared_res, dict):
        raise TileKitError(
            "invalid_manifest", "manifest.json 'resources' must be an object when present"
        )
    declared_map: dict[str, Any] = declared_res or {}

    excluded_real = exclude_path.resolve() if exclude_path else None
    left_out: list[dict[str, str]] = []
    skipped_dirs: dict[str, int] = {}
    files: list[LoadedFile] = []

    all_entries: list[Path] = []
    for cur_root, dirnames, filenames in os.walk(root, followlinks=False):
        cur_p = Path(cur_root)
        # Inspect dot-directories and node_modules without descending unless explicitly named
        keep_dirs: list[str] = []
        for d in sorted(dirnames):
            dp = cur_p / d
            rel_d = dp.relative_to(root).as_posix()
            if dp.is_symlink():
                left_out.append({"file": rel_d, "why": "symbolic link"})
                continue
            if d.startswith(".") or d == "node_modules":
                # Check if any declared resource explicitly lives under this directory
                prefix = "/" + rel_d + "/"
                if any(k.startswith(prefix) for k in declared_map):
                    keep_dirs.append(d)
                else:
                    skipped_dirs[rel_d + "/"] = sum(1 for _ in dp.rglob("*") if _.is_file())
                continue
            keep_dirs.append(d)
        dirnames[:] = keep_dirs
        for fn in sorted(filenames):
            all_entries.append(cur_p / fn)

    for rel_dir, count in sorted(skipped_dirs.items()):
        left_out.append(
            {"file": rel_dir, "why": f"ignored directory ({count} file{'s' if count != 1 else ''})"}
        )

    for abs_p in all_entries:
        rel_posix = abs_p.relative_to(root).as_posix()
        if rel_posix == "manifest.json":
            continue
        if abs_p.name == ".DS_Store":
            continue
        if abs_p.is_symlink():
            left_out.append({"file": rel_posix, "why": "symbolic link"})
            continue
        try:
            st = abs_p.lstat()
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            left_out.append({"file": rel_posix, "why": "non-regular file"})
            continue
        if excluded_real is not None and abs_p.resolve() == excluded_real:
            left_out.append({"file": rel_posix, "why": "output file"})
            continue
        res_path = _rel_to_resource_key(rel_posix)
        explicitly_named = res_path in declared_map
        if abs_p.name.startswith(".") and not explicitly_named:
            left_out.append({"file": rel_posix, "why": "dot-file"})
            continue
        if abs_p.suffix.lower() == ".tile" and not explicitly_named:
            left_out.append({"file": rel_posix, "why": ".tile archive"})
            continue

        data = abs_p.read_bytes()
        raw_entry = declared_map.get(res_path, {})
        headers: dict[str, str] = {}
        ct: str | None = None
        if isinstance(raw_entry, dict):
            for k, v in raw_entry.items():
                if k == "src":
                    continue
                if isinstance(v, str):
                    if k == "content-type":
                        ct = v
                    else:
                        headers[k] = v
        if not ct:
            ct = guess_content_type(abs_p)
        files.append(
            LoadedFile(
                resource_path=res_path,
                rel_file=rel_posix,
                abs_path=abs_p,
                data=data,
                content_type=ct,
                headers=headers,
            )
        )

    return LoadedTileDir(
        root=root, manifest=manifest, files=files, left_out=left_out, has_git=has_git
    )


# ============================================================================
# Validation Engine (dasl | locked | --rules)
# ============================================================================

REMOTE_SUBRESOURCE_HTML_RE = re.compile(
    r"<(?:script|img|iframe|source|audio|video|embed)\b[^>]*?\b(?:src|srcset)\s*=\s*['\"]?\s*(?:https?:)?//",
    re.IGNORECASE,
)
REMOTE_LINK_HTML_RE = re.compile(
    r"<link\b(?![^>]*\brel\s*=\s*['\"]?canonical\b)[^>]*?\bhref\s*=\s*['\"]?\s*(?:https?:)?//",
    re.IGNORECASE,
)
PRECONNECT_HTML_RE = re.compile(
    r"<link\b[^>]*\brel\s*=\s*['\"]?\s*(?:preconnect|dns-prefetch|manifest)\b",
    re.IGNORECASE,
)
FORBIDDEN_TAG_HTML_RE = re.compile(r"<(?:object|embed)\b", re.IGNORECASE)
REMOTE_BASE_HTML_RE = re.compile(r"<base\b[^>]*\bhref\s*=\s*['\"]?\s*(?:https?:)?//", re.IGNORECASE)
REMOTE_CSS_URL_RE = re.compile(r"(?:@import\s+|url\(\s*)['\"]?\s*(?:https?:)?//", re.IGNORECASE)
REMOTE_FETCH_JS_RE = re.compile(r"\bfetch\s*\(\s*['\"`](?:https?:)?//")
NETWORK_API_JS_RE = re.compile(
    r"\b(?:new\s+(?:WebSocket|EventSource|RTCPeerConnection|WebTransport)\b|navigator\.sendBeacon\s*\()"
)
SW_REG_JS_RE = re.compile(r"navigator\.serviceWorker\.register\s*\(")
SHARED_WORKER_JS_RE = re.compile(r"\bnew\s+SharedWorker\s*\(")
BLOB_WORKER_JS_RE = re.compile(r"\bnew\s+Worker\s*\(\s*['\"`](?:blob:|data:)")
ANY_WORKER_JS_RE = re.compile(r"\bnew\s+(?:Worker|SharedWorker)\s*\(")
SYNC_XHR_JS_RE = re.compile(r"\.open\s*\([^)]*,\s*false\s*\)")
STORAGE_JS_RE = re.compile(
    r"\b(?:localStorage|sessionStorage|indexedDB|caches\.(?:open|match|keys)|document\.cookie)\b"
)
WINDOW_OPEN_RE = re.compile(r"\bwindow\.open\s*\(")
TARGET_BLANK_RE = re.compile(r"\btarget\s*=\s*['\"]?_blank['\"]?", re.IGNORECASE)
INTERNAL_HTML_REF_RE = re.compile(
    r"<(?P<tag>script|link|img|source|audio|video|iframe|a)\b[^>]*?\b(?P<attr>src|href)\s*=\s*['\"](?P<url>[^'\"<>]+)['\"]",
    re.IGNORECASE,
)
INTERNAL_JS_QUERY_RE = re.compile(r"\bfetch\s*\(\s*['\"](\/[^'\"?\s]+\?[^'\"]*)['\"]")
HEAD_CHARSET_RE = re.compile(r"<meta\b[^>]*charset\s*=", re.IGNORECASE)
TITLE_TAG_RE = re.compile(r"<title\b[^>]*>[^<]+</title>", re.IGNORECASE)
ROOT_VH_CSS_RE = re.compile(
    r"(?:^|[}\s,])(?:html|body)\s*\{[^}]*height\s*:\s*100(?:vh|%)", re.IGNORECASE
)


def _strip_js_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"(^|[^\:])//[^\n]*", r"\1", text)
    return text


def validate_tile_dir(
    dir_path: Path,
    *,
    profile: str = "dasl",
    rules_path: Path | None = None,
    max_total_bytes: int | None = None,
    max_asset_bytes: int | None = None,
    max_resources: int | None = None,
    exclude_path: Path | None = None,
) -> dict[str, Any]:
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []

    def add_issue(
        bucket: list[dict[str, Any]], code: str, message: str, path: str | None = None
    ) -> None:
        item: dict[str, Any] = {"code": code, "message": message}
        if path:
            item["path"] = path
        bucket.append(item)

    custom_rules: dict[str, Any] = {}
    if rules_path is not None:
        try:
            custom_rules = json.loads(rules_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise TileKitError(
                "invalid_rules", f"failed to load rules file '{rules_path}': {exc}"
            ) from exc
        if not isinstance(custom_rules, dict):
            raise TileKitError("invalid_rules", "rules file must be a JSON object")
        if "profile" in custom_rules and profile == "dasl":
            profile = str(custom_rules["profile"])

    if profile not in ("dasl", "locked"):
        raise TileKitError(
            "invalid_profile", f"unknown profile '{profile}' (expected 'dasl' or 'locked')"
        )

    limits = custom_rules.get("limits", {}) if isinstance(custom_rules.get("limits"), dict) else {}
    default_resources = (
        LOCKED_MAX_RESOURCE_COUNT if profile == "locked" else DEFAULT_MAX_RESOURCE_COUNT
    )
    default_asset = LOCKED_MAX_ASSET_BYTES if profile == "locked" else DEFAULT_MAX_ASSET_BYTES
    default_total = LOCKED_MAX_TOTAL_BYTES if profile == "locked" else DEFAULT_MAX_TOTAL_BYTES
    lim_resources = (
        max_resources
        if max_resources is not None
        else int(limits.get("max_resources", default_resources))
    )
    lim_asset = (
        max_asset_bytes
        if max_asset_bytes is not None
        else int(limits.get("max_asset_bytes", default_asset))
    )
    lim_total = (
        max_total_bytes
        if max_total_bytes is not None
        else int(limits.get("max_total_bytes", default_total))
    )
    lim_manifest = int(limits.get("max_manifest_bytes", DEFAULT_MAX_MANIFEST_BYTES))
    lim_icon_bytes = int(limits.get("max_icon_bytes", DEFAULT_MAX_ICON_BYTES))
    lim_icon_dim = int(limits.get("max_icon_dim", DEFAULT_MAX_ICON_DIM))

    allowed_headers = (
        frozenset(custom_rules["allowed_headers"])
        if isinstance(custom_rules.get("allowed_headers"), list)
        else (LOCKED_ALLOWED_HEADERS if profile == "locked" else DASL_ALLOWED_HEADERS)
    )

    try:
        loaded = load_tile_directory(dir_path, exclude_path=exclude_path, allow_git=True)
    except TileKitError as exc:
        add_issue(errors, exc.code, exc.message, exc.path)
        return {
            "ok": False,
            "profile": profile,
            "errors": errors,
            "warnings": warnings,
            "left_out": [],
            "stats": {},
        }

    manifest = loaded.manifest
    if loaded.has_git:
        add_issue(
            warnings,
            "git_directory",
            "source directory contains .git; bundle from a clean output directory",
        )

    # Manifest metadata checks
    name = manifest.get("name")
    if not isinstance(name, str) or not name.strip():
        add_issue(
            errors,
            "missing_name",
            "manifest.json must include a non-empty 'name' string",
            "manifest.json",
        )
    else:
        tname = name.strip()
        if len(tname) > 100 or len(tname.encode("utf-8")) > 1000:
            add_issue(
                errors,
                "invalid_name",
                "manifest 'name' exceeds 100 characters / 1000 bytes",
                "manifest.json",
            )
        if any(ord(c) < 32 or ord(c) == 127 for c in tname):
            add_issue(
                errors,
                "invalid_name",
                "manifest 'name' contains control characters",
                "manifest.json",
            )

    if "short_name" in manifest:
        sn = manifest["short_name"]
        if (
            not isinstance(sn, str)
            or not sn.strip()
            or len(sn.strip()) > 40
            or len(sn.strip().encode("utf-8")) > 400
        ):
            add_issue(
                errors,
                "invalid_short_name",
                "manifest 'short_name' must be a non-empty string <= 40 chars",
                "manifest.json",
            )

    desc = manifest.get("description")
    if desc is None or (isinstance(desc, str) and not desc.strip()):
        bucket = errors if custom_rules.get("require_description") else warnings
        add_issue(
            bucket,
            "missing_description",
            "manifest.json has no 'description' (recommended for cards and indexes)",
            "manifest.json",
        )
    elif (
        not isinstance(desc, str)
        or len(desc.strip()) > 300
        or len(desc.strip().encode("utf-8")) > 3000
    ):
        add_issue(
            errors,
            "invalid_description",
            "manifest 'description' must be a string <= 300 characters",
            "manifest.json",
        )

    for color_key in ("theme_color", "background_color"):
        if color_key in manifest:
            cv = manifest[color_key]
            if not isinstance(cv, str) or not cv.strip():
                add_issue(
                    errors,
                    "invalid_color",
                    f"manifest '{color_key}' must be a non-empty string",
                    "manifest.json",
                )
            elif not HEX_COLOR_RE.match(cv.strip()):
                bucket = errors if profile == "locked" else warnings
                add_issue(
                    bucket,
                    "invalid_color",
                    f"manifest '{color_key}' should be #RGB or #RRGGBB (got '{cv}')",
                    "manifest.json",
                )

    sizing = manifest.get("sizing")
    fit_mode = "none"
    if sizing is not None:
        if not isinstance(sizing, dict):
            add_issue(
                errors, "invalid_sizing", "manifest 'sizing' must be an object", "manifest.json"
            )
        else:
            for dim_key in ("width", "height", "minWidth", "minHeight", "maxWidth", "maxHeight"):
                if dim_key in sizing:
                    dv = sizing[dim_key]
                    if type(dv) is not int or dv < 1 or dv > 8192:
                        add_issue(
                            errors,
                            "invalid_sizing",
                            f"sizing.{dim_key} must be an integer in 1..=8192",
                            "manifest.json",
                        )
            if (
                isinstance(sizing.get("minWidth"), int)
                and isinstance(sizing.get("maxWidth"), int)
                and sizing["minWidth"] > sizing["maxWidth"]
            ):
                add_issue(
                    warnings,
                    "invalid_sizing",
                    "sizing.minWidth exceeds sizing.maxWidth",
                    "manifest.json",
                )
            if (
                isinstance(sizing.get("minHeight"), int)
                and isinstance(sizing.get("maxHeight"), int)
                and sizing["minHeight"] > sizing["maxHeight"]
            ):
                add_issue(
                    warnings,
                    "invalid_sizing",
                    "sizing.minHeight exceeds sizing.maxHeight",
                    "manifest.json",
                )
            if "fit" in sizing:
                if sizing["fit"] not in SIZING_FIT_VALUES:
                    add_issue(
                        errors,
                        "invalid_sizing",
                        f"sizing.fit must be one of {sorted(SIZING_FIT_VALUES)}",
                        "manifest.json",
                    )
                else:
                    fit_mode = sizing["fit"]

    if "categories" in manifest:
        cats = manifest["categories"]
        if not isinstance(cats, list) or not all(isinstance(c, str) and c.strip() for c in cats):
            add_issue(
                errors,
                "invalid_categories",
                "manifest 'categories' must be an array of non-empty strings",
                "manifest.json",
            )

    if "prev" in manifest:
        prev = manifest["prev"]
        prev_str = (
            prev.get("$link") if isinstance(prev, dict) and set(prev.keys()) == {"$link"} else prev
        )
        if not isinstance(prev_str, str):
            add_issue(
                errors,
                "invalid_prev",
                "manifest 'prev' must be a DRISL CID string or {'$link': '<cid>'}",
                "manifest.json",
            )
        else:
            try:
                parse_cid_str(prev_str, expected_codec=CODEC_DRISL)
            except TileKitError as exc:
                add_issue(
                    errors,
                    "invalid_prev",
                    f"invalid manifest 'prev' CID: {exc.message}",
                    "manifest.json",
                )

    # Resource collection & path/size/header checks
    by_path: dict[str, LoadedFile] = {}
    unique_cids: dict[CidLink, int] = {}
    strict_paths = profile == "locked"
    for lf in loaded.files:
        path_err = validate_resource_path(lf.resource_path, locked=strict_paths)
        if path_err:
            add_issue(errors, path_err[0], path_err[1], lf.resource_path)
            continue
        if lf.resource_path in by_path:
            add_issue(
                errors,
                "duplicate_path",
                f"duplicate resource path '{lf.resource_path}'",
                lf.resource_path,
            )
            continue
        by_path[lf.resource_path] = lf
        cid = raw_cid(lf.data)
        unique_cids.setdefault(cid, len(lf.data))
        if len(lf.data) > lim_asset:
            add_issue(
                errors,
                "asset_too_large",
                f"resource exceeds {lim_asset} bytes ({len(lf.data)} B)",
                lf.resource_path,
            )

    # Check declared resources in manifest.json that don't correspond to files
    declared_res = manifest.get("resources") if isinstance(manifest.get("resources"), dict) else {}
    for res_key, res_val in declared_res.items():
        perr = validate_resource_path(res_key, locked=strict_paths)
        if perr:
            add_issue(errors, perr[0], perr[1], res_key)
            continue
        if res_key not in by_path:
            add_issue(
                errors,
                "missing_resource",
                f"manifest.json declares resource '{res_key}' with no matching file",
                res_key,
            )
        if not isinstance(res_val, dict):
            add_issue(
                errors,
                "invalid_manifest",
                f"manifest resources['{res_key}'] must be an object",
                res_key,
            )
            continue
        for hk, hv in res_val.items():
            if hk == "src":
                continue
            if hk != hk.lower():
                add_issue(
                    errors,
                    "unsupported_header",
                    f"header '{hk}' on '{res_key}' must be lowercase",
                    res_key,
                )
                continue
            if hk == "content-encoding":
                add_issue(
                    warnings,
                    "ignored_header",
                    f"MASL ignores 'content-encoding' on '{res_key}'",
                    res_key,
                )
                continue
            if hk not in allowed_headers:
                add_issue(
                    errors,
                    "unsupported_header",
                    f"unsupported header '{hk}' on '{res_key}' for profile '{profile}'",
                    res_key,
                )
                continue
            if (
                not isinstance(hv, str)
                or not hv
                or len(hv.encode("utf-8")) > MAX_HEADER_VALUE_BYTES
                or any(c in hv for c in ("\r", "\n", "\x00"))
            ):
                add_issue(
                    errors,
                    "unsupported_header",
                    f"invalid header value for '{hk}' on '{res_key}'",
                    res_key,
                )
                continue
            if hk == "content-security-policy" and csp_has_reporting(hv):
                add_issue(
                    errors,
                    "unsupported_header",
                    "content-security-policy must not contain report-uri or report-to",
                    res_key,
                )
            if hk == "sourcemap" and hv.strip() not in by_path:
                add_issue(
                    errors,
                    "invalid_sourcemap",
                    f"sourcemap header '{hv}' does not point to a resource in this tile",
                    res_key,
                )
            if hk == "speculation-rules":
                add_issue(
                    warnings,
                    "ignored_header",
                    "hosts drop 'speculation-rules' headers on tile resources",
                    res_key,
                )

    if len(by_path) > lim_resources:
        add_issue(
            errors,
            "too_many_resources",
            f"tile has {len(by_path)} resources (limit {lim_resources})",
        )

    total_bytes = sum(len(lf.data) for lf in by_path.values())
    total_unique_bytes = sum(unique_cids.values())
    if profile == "locked":
        if total_bytes > lim_total:
            add_issue(
                errors,
                "package_too_large",
                f"total resource bytes across paths {total_bytes} exceeds {lim_total}",
            )
    elif total_unique_bytes > lim_total:
        add_issue(
            errors,
            "package_too_large",
            f"total unique resource bytes {total_unique_bytes} exceeds {lim_total}",
        )

    # Root '/' check
    root_file = by_path.get("/")
    if root_file is None:
        add_issue(
            errors,
            "missing_root",
            "tile must include index.html at the root directory (mapped to '/')",
        )
    elif media_type_essence(root_file.content_type) != "text/html":
        add_issue(
            errors,
            "invalid_root_mime",
            f"root '/' resource must have media type text/html (got '{root_file.content_type}')",
            "/",
        )

    # Icons & screenshots checks
    icons = manifest.get("icons")
    require_icon = bool(custom_rules.get("require_icon", profile == "locked"))
    require_icon_purpose = custom_rules.get("require_icon_purpose")
    if icons is None or (isinstance(icons, list) and len(icons) == 0):
        bucket = errors if require_icon else warnings
        add_issue(
            bucket,
            "missing_icon",
            "manifest.json has no icons entry (recommended: 128x128 PNG at /icon.png)",
            "manifest.json",
        )
    elif not isinstance(icons, list):
        add_issue(errors, "invalid_icon", "manifest 'icons' must be an array", "manifest.json")
    else:
        if len(icons) > MAX_ICON_COUNT:
            add_issue(
                errors,
                "invalid_icon",
                f"manifest 'icons' exceeds {MAX_ICON_COUNT} entries",
                "manifest.json",
            )
        for idx, entry in enumerate(icons):
            if not isinstance(entry, dict) or not isinstance(entry.get("src"), str):
                add_issue(
                    errors,
                    "invalid_icon",
                    f"icons[{idx}] must be an object with string 'src'",
                    "manifest.json",
                )
                continue
            if "type" in entry:
                add_issue(
                    warnings,
                    "masl_icon_type",
                    f"icons[{idx}] should omit 'type' (MASL derives MIME type from resources)",
                    "manifest.json",
                )
            isrc = entry["src"]
            if isrc not in by_path:
                add_issue(
                    errors,
                    "missing_icon_resource",
                    f"icons[{idx}].src '{isrc}' is not in tile resources",
                    isrc,
                )
                continue
            ilf = by_path[isrc]
            if profile == "locked":
                if len(ilf.data) > lim_icon_bytes:
                    add_issue(
                        errors,
                        "icon_too_large",
                        f"icon '{isrc}' is {len(ilf.data)} bytes (locked limit {lim_icon_bytes})",
                        isrc,
                    )
                info = inspect_raster_image(ilf.data)
                if info is None:
                    add_issue(
                        errors,
                        "non_raster_icon",
                        f"icon '{isrc}' must be a valid PNG, JPEG, or WebP raster image in locked profile",
                        isrc,
                    )
                else:
                    mime, iw, ih = info
                    if iw > lim_icon_dim or ih > lim_icon_dim:
                        add_issue(
                            errors,
                            "icon_too_large",
                            f"icon '{isrc}' is {iw}x{ih}px (locked limit {lim_icon_dim}px)",
                            isrc,
                        )
                    if media_type_essence(ilf.content_type) != mime:
                        add_issue(
                            warnings,
                            "icon_mime_mismatch",
                            f"icon '{isrc}' bytes are {mime} but content-type is {ilf.content_type}",
                            isrc,
                        )
                if idx == 0 and entry.get("purpose") is None:
                    add_issue(
                        warnings,
                        "missing_icon_purpose",
                        "first icon should set purpose: 'any' for native tile cards",
                        "manifest.json",
                    )
            if require_icon_purpose and idx == 0 and entry.get("purpose") != require_icon_purpose:
                add_issue(
                    errors,
                    "invalid_icon_purpose",
                    f"first icon must set purpose: '{require_icon_purpose}'",
                    "manifest.json",
                )

    screenshots = manifest.get("screenshots")
    if screenshots is not None:
        if not isinstance(screenshots, list):
            add_issue(
                errors,
                "invalid_screenshot",
                "manifest 'screenshots' must be an array",
                "manifest.json",
            )
        else:
            for idx, entry in enumerate(screenshots):
                if not isinstance(entry, dict) or not isinstance(entry.get("src"), str):
                    add_issue(
                        errors,
                        "invalid_screenshot",
                        f"screenshots[{idx}] must be an object with string 'src'",
                        "manifest.json",
                    )
                    continue
                if "type" in entry:
                    add_issue(
                        warnings,
                        "masl_screenshot_type",
                        f"screenshots[{idx}] should omit 'type' per MASL",
                        "manifest.json",
                    )
                if entry["src"] not in by_path:
                    add_issue(
                        errors,
                        "missing_screenshot_resource",
                        f"screenshots[{idx}].src '{entry['src']}' is not in tile resources",
                        entry["src"],
                    )

    # Static content checks across resources
    has_wasm = False
    for rpath, lf in sorted(by_path.items()):
        essence = media_type_essence(lf.content_type)
        ext = lf.abs_path.suffix.lower()

        # WASM detection
        is_wasm = (
            rpath.lower().endswith(".wasm")
            or essence == "application/wasm"
            or lf.data.startswith(WASM_MAGIC)
        )
        text_content: str | None = None
        if (
            essence.startswith("text/")
            or essence in ("application/javascript", "application/json", "image/svg+xml")
            or ext in TEXT_EXTENSIONS
        ):
            try:
                text_content = lf.data.decode("utf-8")
            except UnicodeDecodeError:
                text_content = None

        if text_content is not None and (
            essence in ("text/html", "text/javascript", "application/javascript")
            or ext in (".html", ".htm", ".js", ".mjs")
        ):
            stripped = (
                _strip_js_comments(text_content)
                if ext in (".js", ".mjs")
                or essence in ("text/javascript", "application/javascript")
                else text_content
            )
            if WASM_API_RE.search(stripped):
                is_wasm = True
        if is_wasm:
            has_wasm = True
            if profile == "locked":
                add_issue(
                    errors,
                    "wasm_forbidden",
                    f"WebAssembly detected in '{rpath}' (unavailable in locked profile)",
                    rpath,
                )

        if text_content is None:
            continue

        if essence == "text/html" or ext in (".html", ".htm"):
            if rpath == "/":
                if not HEAD_CHARSET_RE.search(text_content):
                    add_issue(
                        warnings,
                        "missing_charset",
                        'index.html should declare <meta charset="utf-8">',
                        "/",
                    )
                if not TITLE_TAG_RE.search(text_content):
                    add_issue(
                        warnings,
                        "missing_title",
                        "index.html should include a non-empty <title>",
                        "/",
                    )
            if REMOTE_SUBRESOURCE_HTML_RE.search(text_content):
                add_issue(
                    errors,
                    "remote_url",
                    "HTML loads a remote http(s):// subresource; bundle all assets locally",
                    rpath,
                )
            if REMOTE_LINK_HTML_RE.search(text_content):
                add_issue(
                    errors,
                    "remote_url",
                    "HTML <link> references a remote http(s):// URL; bundle stylesheets/fonts locally",
                    rpath,
                )
            if PRECONNECT_HTML_RE.search(text_content):
                add_issue(
                    errors,
                    "forbidden_link_rel",
                    "HTML uses preconnect, dns-prefetch, or manifest <link>, which is disallowed in tiles",
                    rpath,
                )
            if FORBIDDEN_TAG_HTML_RE.search(text_content):
                add_issue(
                    errors,
                    "forbidden_element",
                    "HTML uses <object> or <embed>, which is blocked by tile CSP",
                    rpath,
                )
            if REMOTE_BASE_HTML_RE.search(text_content):
                add_issue(
                    errors,
                    "forbidden_base",
                    "HTML <base href> must not point to an external origin",
                    rpath,
                )
            if TARGET_BLANK_RE.search(text_content):
                bucket = errors if profile == "locked" else warnings
                add_issue(
                    bucket,
                    "target_blank",
                    'target="_blank" does not open windows in tiles; use standard <a href> or tp-link',
                    rpath,
                )
            # Check internal resource references exist
            for match in INTERNAL_HTML_REF_RE.finditer(text_content):
                tag = match.group("tag").lower()
                url = match.group("url").strip()
                url_lower = url.lower()
                if not url or url_lower.startswith(
                    ("#", "data:", "blob:", "mailto:", "tel:", "javascript:")
                ):
                    continue
                if url_lower.startswith(("http://", "https://", "//")):
                    # Already checked non-<a> above
                    continue
                if tag == "a" and url_lower.startswith("https:"):
                    continue
                parsed = urllib.parse.urlsplit(url)
                if parsed.query and profile == "locked":
                    add_issue(
                        errors,
                        "query_string_forbidden",
                        f"query string on internal URL '{url}' is disallowed in locked profile",
                        rpath,
                    )
                target_path = parsed.path
                if not target_path:
                    continue
                if not target_path.startswith("/"):
                    base_dir = "/" if rpath == "/" else rpath.rsplit("/", 1)[0] + "/"
                    target_path = urllib.parse.urljoin(
                        "https://tile.invalid" + base_dir, target_path
                    )
                    target_path = urllib.parse.urlsplit(target_path).path
                if target_path.lower().startswith(RESERVED_PREFIX_LOWER + "/"):
                    continue
                if target_path not in by_path:
                    add_issue(
                        errors,
                        "broken_reference",
                        f"HTML references '{url}' (resolved '{target_path}'), which is not in tile resources",
                        rpath,
                    )

        if essence == "text/css" or ext == ".css" or essence == "text/html":
            if REMOTE_CSS_URL_RE.search(text_content):
                add_issue(
                    errors,
                    "remote_url",
                    "CSS loads a remote http(s):// URL; bundle fonts and images locally",
                    rpath,
                )
            if fit_mode in ("height", "both") and ROOT_VH_CSS_RE.search(text_content):
                add_issue(
                    warnings,
                    "fit_viewport_height",
                    "avoid height: 100%/100vh on html/body when sizing.fit tracks height",
                    rpath,
                )

        if essence in ("text/javascript", "application/javascript", "text/html") or ext in (
            ".js",
            ".mjs",
            ".html",
            ".htm",
        ):
            code = _strip_js_comments(text_content) if ext in (".js", ".mjs") else text_content
            if REMOTE_FETCH_JS_RE.search(code) or NETWORK_API_JS_RE.search(code):
                add_issue(
                    errors,
                    "network_api",
                    "script attempts outbound network access (blocked in tiles)",
                    rpath,
                )
            if SW_REG_JS_RE.search(code):
                add_issue(
                    errors,
                    "service_worker",
                    "tiles must not register their own service worker",
                    rpath,
                )
            if SHARED_WORKER_JS_RE.search(code) or BLOB_WORKER_JS_RE.search(code):
                add_issue(
                    errors,
                    "forbidden_worker",
                    "SharedWorker and blob:/data: Workers are forbidden in tiles",
                    rpath,
                )
            if SYNC_XHR_JS_RE.search(code):
                add_issue(
                    errors,
                    "sync_xhr",
                    "synchronous XMLHttpRequest is refused by tile runtimes",
                    rpath,
                )
            if profile == "locked" and ANY_WORKER_JS_RE.search(code):
                add_issue(
                    errors, "worker_forbidden", "Web Workers are disabled in locked profile", rpath
                )
            if STORAGE_JS_RE.search(code):
                bucket = errors if profile == "locked" else warnings
                msg = (
                    "browser storage (localStorage/sessionStorage/IndexedDB/caches/cookies) is unavailable in locked profile"
                    if profile == "locked"
                    else "browser storage is wiped on reload in tiles; persist state via a host protocol instead"
                )
                add_issue(bucket, "ephemeral_storage", msg, rpath)
            if WINDOW_OPEN_RE.search(code):
                bucket = errors if profile == "locked" else warnings
                add_issue(
                    bucket,
                    "window_open",
                    "window.open() returns null in tiles; use tp-link openLink() instead",
                    rpath,
                )
            if profile == "locked" and INTERNAL_JS_QUERY_RE.search(code):
                add_issue(
                    errors,
                    "query_string_forbidden",
                    "query string in internal fetch() path is disallowed in locked profile",
                    rpath,
                )

    # Custom extension rules (forbid_patterns / require_patterns)
    for rule in custom_rules.get("forbid_patterns", []) or []:
        if not isinstance(rule, dict) or not rule.get("pattern"):
            continue
        try:
            pat = re.compile(str(rule["pattern"]))
            file_re = re.compile(str(rule["files"])) if rule.get("files") else None
        except re.error as exc:
            raise TileKitError("invalid_rules", f"invalid regex in forbid_patterns: {exc}") from exc
        sev = rule.get("severity", "error")
        for rpath, lf in sorted(by_path.items()):
            if file_re and not (file_re.search(rpath) or file_re.search(lf.rel_file)):
                continue
            try:
                txt = lf.data.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if pat.search(txt):
                bucket = warnings if sev == "warning" else errors
                add_issue(
                    bucket,
                    str(rule.get("id", "custom_forbid")),
                    str(rule.get("message", f"matched forbidden pattern {rule['pattern']}")),
                    rpath,
                )

    for rule in custom_rules.get("require_patterns", []) or []:
        if not isinstance(rule, dict) or not rule.get("pattern"):
            continue
        try:
            pat = re.compile(str(rule["pattern"]))
            file_re = re.compile(str(rule["files"])) if rule.get("files") else None
        except re.error as exc:
            raise TileKitError(
                "invalid_rules", f"invalid regex in require_patterns: {exc}"
            ) from exc
        sev = rule.get("severity", "error")
        matched = False
        for rpath, lf in sorted(by_path.items()):
            if file_re and not (file_re.search(rpath) or file_re.search(lf.rel_file)):
                continue
            try:
                txt = lf.data.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if pat.search(txt):
                matched = True
                break
        if not matched:
            bucket = warnings if sev == "warning" else errors
            add_issue(
                bucket,
                str(rule.get("id", "custom_require")),
                str(rule.get("message", f"missing required pattern {rule['pattern']}")),
            )

    # Verify manifest DRISL encoding fits under manifest cap when no structural errors
    manifest_bytes_len = 0
    if not errors:
        try:
            header_obj = _build_car_header_obj(loaded, allowed_headers)
            manifest_bytes_len = len(encode_drisl(header_obj, max_bytes=lim_manifest))
        except TileKitError as exc:
            add_issue(errors, exc.code, exc.message, exc.path)

    return {
        "ok": len(errors) == 0,
        "profile": profile,
        "errors": errors,
        "warnings": warnings,
        "left_out": loaded.left_out,
        "stats": {
            "resource_count": len(by_path),
            "unique_blob_count": len(unique_cids),
            "total_bytes": total_bytes,
            "total_unique_bytes": total_unique_bytes,
            "manifest_drisl_bytes": manifest_bytes_len,
            "has_wasm": has_wasm,
        },
    }


def _build_car_header_obj(loaded: LoadedTileDir, allowed_headers: frozenset[str]) -> dict[str, Any]:
    manifest = loaded.manifest
    header: dict[str, Any] = {}
    for k, v in manifest.items():
        if k in ("resources", "version", "roots"):
            continue
        if k == "prev":
            pstr = v.get("$link") if isinstance(v, dict) and set(v.keys()) == {"$link"} else v
            if isinstance(pstr, str):
                header["prev"] = parse_cid_str(pstr, expected_codec=CODEC_DRISL)
            continue
        header[k] = v

    res_map: dict[str, Any] = {}
    for lf in loaded.files:
        cid = raw_cid(lf.data)
        entry: dict[str, Any] = {
            "src": cid,
            "content-type": lf.content_type,
        }
        for hk, hv in lf.headers.items():
            if hk == "content-encoding":
                continue
            if hk in allowed_headers:
                entry[hk] = hv
        res_map[lf.resource_path] = entry

    header["resources"] = res_map
    header["version"] = 1
    header["roots"] = []
    return header


# ============================================================================
# Subcommands: init, validate, pack, inspect, unpack, icon
# ============================================================================


def _skill_assets_starter() -> Path:
    return Path(__file__).resolve().parent.parent / "assets" / "starter"


def _assert_no_symlink_in_path(root: Path, rel_path: str) -> Path:
    root_real = root.resolve()
    cur = root_real
    parts = [p for p in Path(rel_path).parts if p not in ("", ".")]
    for part in parts:
        if part == "..":
            raise TileKitError("invalid_path", f"path traversal disallowed: {rel_path}")
        cur = cur / part
        if cur.is_symlink():
            raise TileKitError(
                "symlink_forbidden", f"refusing to write through symbolic link: {rel_path}"
            )
    resolved_parent = cur.parent.resolve()
    if resolved_parent != root_real and root_real not in resolved_parent.parents:
        raise TileKitError(
            "invalid_path", f"refusing to write outside target directory: {rel_path}"
        )
    return cur


def cmd_init(args: argparse.Namespace) -> dict[str, Any]:
    if args.theme_color and not HEX_COLOR_RE.match(args.theme_color):
        raise TileKitError(
            "invalid_color", f"--theme-color must be #RGB or #RRGGBB (got '{args.theme_color}')"
        )
    if args.bg_color and not HEX_COLOR_RE.match(args.bg_color):
        raise TileKitError(
            "invalid_color", f"--bg-color must be #RGB or #RRGGBB (got '{args.bg_color}')"
        )
    raw_target = Path(args.dir)
    if raw_target.is_symlink():
        raise TileKitError(
            "symlink_forbidden", f"target directory must not be a symlink: {args.dir}"
        )
    target = raw_target.resolve()
    if target.exists() and any(target.iterdir()) and not args.force:
        raise TileKitError(
            "target_not_empty", f"directory '{args.dir}' is not empty (pass --force to overwrite)"
        )

    if args.template:
        raw_tmpl = Path(args.template)
        if not raw_tmpl.is_dir():
            raise TileKitError("missing_template", f"template directory not found: {args.template}")
        template_dir = raw_tmpl.resolve()
        if target == template_dir or template_dir in target.parents:
            raise TileKitError(
                "invalid_path", "target directory cannot be inside the template directory"
            )
    else:
        template_dir = _skill_assets_starter()

    target.mkdir(parents=True, exist_ok=True)
    created: list[str] = []
    safe_name = html.escape(args.name, quote=False)

    if template_dir.is_dir():
        for cur_root, dirnames, filenames in os.walk(template_dir, followlinks=False):
            cur_p = Path(cur_root)
            dirnames[:] = sorted(dirnames)
            for d in list(dirnames):
                if (cur_p / d).is_symlink():
                    raise TileKitError(
                        "symlink_forbidden",
                        f"refusing to copy symlink directory from template: {d}",
                    )
            for fn in sorted(filenames):
                src = cur_p / fn
                if src.is_symlink() or not stat.S_ISREG(src.lstat().st_mode):
                    raise TileKitError(
                        "symlink_forbidden",
                        f"refusing to copy symlink or non-regular file from template: {fn}",
                    )
                rel = src.relative_to(template_dir).as_posix()
                dest = _assert_no_symlink_in_path(target, rel)
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dest)
                created.append(rel)
    else:
        # Built-in minimal fallback if script is copied standalone without assets/starter
        idx_dest = _assert_no_symlink_in_path(target, "index.html")
        idx_dest.write_text(
            '<!doctype html>\n<html lang="en">\n<head>\n'
            '  <meta charset="utf-8">\n'
            '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
            f"  <title>{safe_name}</title>\n"
            '  <link rel="icon" href="/icon.png">\n'
            '  <link rel="stylesheet" href="/style.css">\n'
            "</head>\n<body>\n"
            f'  <main><h1 id="title">{safe_name}</h1><p id="status">Ready.</p></main>\n'
            '  <script type="module" src="/app.js"></script>\n'
            "</body>\n</html>\n",
            encoding="utf-8",
        )
        _assert_no_symlink_in_path(target, "style.css").write_text(
            ":root { color-scheme: light dark; font-family: system-ui, sans-serif; }\n"
            "body { margin: 0; padding: 1rem; }\n",
            encoding="utf-8",
        )
        _assert_no_symlink_in_path(target, "app.js").write_text(
            "const status = document.getElementById('status');\n"
            "try {\n"
            "  const data = await import('/.well-known/web-tiles/data.js');\n"
            "  data.addDataHandler((payload) => {\n"
            "    status.textContent = JSON.stringify(payload);\n"
            "  });\n"
            "  data.listen();\n"
            "} catch {\n"
            "  status.textContent = 'Running standalone.';\n"
            "}\n",
            encoding="utf-8",
        )
        created.extend(["index.html", "style.css", "app.js"])

    # Update manifest.json with requested metadata
    mpath = _assert_no_symlink_in_path(target, "manifest.json")
    manifest = json.loads(mpath.read_text(encoding="utf-8")) if mpath.is_file() else {}
    manifest["name"] = args.name
    if args.description:
        manifest["description"] = args.description
    elif "description" not in manifest:
        manifest["description"] = f"Interactive Web Tile: {args.name}."
    if args.theme_color:
        manifest["theme_color"] = args.theme_color
    elif "theme_color" not in manifest:
        manifest["theme_color"] = "#1D4ED8"
    if args.bg_color:
        manifest["background_color"] = args.bg_color
    elif "background_color" not in manifest:
        manifest["background_color"] = "#FFFFFF"
    if "icons" not in manifest:
        manifest["icons"] = [{"src": "/icon.png", "sizes": "128x128", "purpose": "any"}]
    if "sizing" not in manifest:
        manifest["sizing"] = {"width": 480, "height": 360}
    mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    if "manifest.json" not in created:
        created.append("manifest.json")

    # Update HTML <title> and starter <h1>, plus starter CSS theme colors (callback replacers prevent backreference injection)
    idx_path = _assert_no_symlink_in_path(target, "index.html")
    if idx_path.is_file() and args.name:
        html_txt = idx_path.read_text(encoding="utf-8")
        html_txt = re.sub(
            r"<title>.*?</title>",
            lambda _m: f"<title>{safe_name}</title>",
            html_txt,
            count=1,
            flags=re.S,
        )
        html_txt = re.sub(
            r'(<h1\b[^>]*id="title"[^>]*>).*?(</h1>)',
            lambda m: f"{m.group(1)}{safe_name}{m.group(2)}",
            html_txt,
            count=1,
            flags=re.S,
        )
        idx_path.write_text(html_txt, encoding="utf-8")

    css_path = _assert_no_symlink_in_path(target, "style.css")
    if css_path.is_file() and (args.theme_color or args.bg_color):
        css_txt = css_path.read_text(encoding="utf-8")
        if args.theme_color:
            css_txt = re.sub(
                r"(--accent:\s*)#[0-9a-fA-F]{3,6}(;)",
                lambda m: f"{m.group(1)}{args.theme_color}{m.group(2)}",
                css_txt,
                count=1,
            )
        if args.bg_color:
            css_txt = re.sub(
                r"(--bg:\s*)#[0-9a-fA-F]{3,6}(;)",
                lambda m: f"{m.group(1)}{args.bg_color}{m.group(2)}",
                css_txt,
                count=1,
            )
        css_path.write_text(css_txt, encoding="utf-8")

    # Generate icon.png if missing or custom colors/text requested
    icon_path = _assert_no_symlink_in_path(target, "icon.png")
    if not icon_path.is_file() or args.theme_color or args.icon_text:
        png = render_icon_png(
            size=128,
            bg_hex=manifest.get("theme_color", "#1D4ED8"),
            fg_hex="#FFFFFF",
            text=args.icon_text,
        )
        icon_path.write_bytes(png)
        if "icon.png" not in created:
            created.append("icon.png")

    return {"ok": True, "dir": str(target), "files": sorted(set(created))}


def cmd_validate(args: argparse.Namespace) -> dict[str, Any]:
    rules_p = Path(args.rules) if args.rules else None
    report = validate_tile_dir(
        Path(args.dir),
        profile=args.profile,
        rules_path=rules_p,
        max_total_bytes=args.max_total,
        max_asset_bytes=args.max_asset,
        max_resources=args.max_resources,
    )
    if args.strict and report["warnings"]:
        report["ok"] = False
    return report


def cmd_pack(args: argparse.Namespace) -> dict[str, Any]:
    src_dir = Path(args.dir)
    out_path = Path(args.output).resolve()
    rules_p = Path(args.rules) if args.rules else None

    loaded = load_tile_directory(src_dir, exclude_path=out_path, allow_git=args.force)
    validation = validate_tile_dir(
        src_dir,
        profile=args.profile,
        rules_path=rules_p,
        max_total_bytes=args.max_total,
        max_asset_bytes=args.max_asset,
        max_resources=args.max_resources,
        exclude_path=out_path,
    )
    if args.strict and validation["warnings"]:
        validation["ok"] = False
    if not validation["ok"]:
        return {
            "ok": False,
            "error": "validation failed; fix errors before packing",
            "errors": validation["errors"],
            "warnings": validation["warnings"],
        }

    effective_profile = validation["profile"]
    allowed = LOCKED_ALLOWED_HEADERS if effective_profile == "locked" else DASL_ALLOWED_HEADERS
    default_total = (
        LOCKED_MAX_TOTAL_BYTES if effective_profile == "locked" else DEFAULT_MAX_TOTAL_BYTES
    )
    default_asset = (
        LOCKED_MAX_ASSET_BYTES if effective_profile == "locked" else DEFAULT_MAX_ASSET_BYTES
    )
    default_resources = (
        LOCKED_MAX_RESOURCE_COUNT if effective_profile == "locked" else DEFAULT_MAX_RESOURCE_COUNT
    )
    lim_total = args.max_total if args.max_total is not None else default_total
    lim_asset = args.max_asset if args.max_asset is not None else default_asset
    lim_manifest = DEFAULT_MAX_MANIFEST_BYTES
    lim_resources = args.max_resources if args.max_resources is not None else default_resources
    if rules_p is not None and rules_p.is_file():
        try:
            cr = json.loads(rules_p.read_text(encoding="utf-8"))
            if isinstance(cr, dict):
                if isinstance(cr.get("allowed_headers"), list):
                    allowed = frozenset(cr["allowed_headers"])
                lims = cr.get("limits")
                if isinstance(lims, dict):
                    if args.max_total is None and "max_total_bytes" in lims:
                        lim_total = int(lims["max_total_bytes"])
                    if args.max_asset is None and "max_asset_bytes" in lims:
                        lim_asset = int(lims["max_asset_bytes"])
                    if "max_manifest_bytes" in lims:
                        lim_manifest = int(lims["max_manifest_bytes"])
                    if args.max_resources is None and "max_resources" in lims:
                        lim_resources = int(lims["max_resources"])
        except Exception:
            pass
    header_obj = _build_car_header_obj(loaded, allowed)
    header_bytes = encode_drisl(header_obj, max_bytes=lim_manifest)
    manifest_cid = drisl_cid(header_bytes)

    # Sort '/' first, then remaining paths deterministically
    sorted_files = sorted(
        loaded.files, key=lambda lf: (0 if lf.resource_path == "/" else 1, lf.resource_path)
    )
    ordered_blocks = [(raw_cid(lf.data), lf.data) for lf in sorted_files]
    car_bytes = encode_car_v1(header_bytes, ordered_blocks)

    # Self-verify written bytes before returning
    parse_car_v1(
        car_bytes,
        max_total_bytes=lim_total,
        max_asset_bytes=lim_asset,
        max_manifest_bytes=lim_manifest,
        max_blocks=max(lim_resources * 2, DEFAULT_MAX_RESOURCE_COUNT * 2),
    )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(car_bytes)

    return {
        "ok": True,
        "output": str(out_path),
        "manifest_cid": manifest_cid.to_string(),
        "car_bytes": len(car_bytes),
        "sha256": hashlib.sha256(car_bytes).hexdigest(),
        "resource_count": len(sorted_files),
        "unique_blocks": len({cid for cid, _ in ordered_blocks}),
        "warnings": validation["warnings"],
        "left_out": loaded.left_out,
    }


def _to_json_friendly(val: Any) -> Any:
    if isinstance(val, CidLink):
        return {"$link": val.to_string()}
    if isinstance(val, bytes):
        return {"$bytes": base64.b64encode(val).decode("ascii")}
    if isinstance(val, list):
        return [_to_json_friendly(x) for x in val]
    if isinstance(val, dict):
        return {k: _to_json_friendly(v) for k, v in val.items()}
    return val


def _extract_src_cid(entry: Any) -> CidLink:
    if not isinstance(entry, dict):
        raise TileKitError("invalid_drisl", "resource entry must be a map")
    src = entry.get("src")
    if isinstance(src, CidLink):
        if src.codec != CODEC_RAW:
            raise TileKitError("invalid_drisl", "resource src CID must use raw codec 0x55")
        return src
    if isinstance(src, dict) and src.get("$type") == "blob" and isinstance(src.get("ref"), CidLink):
        ref = src["ref"]
        if ref.codec != CODEC_RAW:
            raise TileKitError("invalid_drisl", "ATProto blob ref must use raw codec 0x55")
        return ref
    raise TileKitError("invalid_drisl", "resource entry missing valid CID 'src'")


MAX_CAR_FILE_BYTES = DEFAULT_MAX_TOTAL_BYTES + DEFAULT_MAX_MANIFEST_BYTES + (2 * 1024 * 1024)


def _read_car_file_bounded(path_str: str) -> tuple[Path, bytes]:
    in_path = Path(path_str).resolve()
    if not in_path.is_file():
        raise TileKitError("missing_file", f"tile archive not found: {path_str}")
    st = in_path.stat()
    if st.st_size > MAX_CAR_FILE_BYTES:
        raise TileKitError(
            "package_too_large",
            f"tile archive exceeds maximum readable size of {MAX_CAR_FILE_BYTES} bytes",
        )
    return in_path, in_path.read_bytes()


def cmd_inspect(args: argparse.Namespace) -> dict[str, Any]:
    in_path, raw = _read_car_file_bounded(args.tile)
    parsed = parse_car_v1(raw)
    manifest = parsed.manifest
    res_map = manifest.get("resources")
    if not isinstance(res_map, dict) or "/" not in res_map:
        raise TileKitError("missing_root", "manifest missing resources map or '/' entry")
    if len(res_map) > DEFAULT_MAX_RESOURCE_COUNT:
        raise TileKitError(
            "too_many_resources",
            f"manifest lists {len(res_map)} resources (max {DEFAULT_MAX_RESOURCE_COUNT})",
        )

    referenced: set[CidLink] = set()
    resources_out: list[dict[str, Any]] = []
    for rpath in sorted(res_map.keys()):
        perr = validate_resource_path(rpath)
        if perr:
            raise TileKitError(perr[0], perr[1], rpath)
        entry = res_map[rpath]
        cid = _extract_src_cid(entry)
        if cid not in parsed.raw_blocks:
            raise TileKitError(
                "missing_resource", f"missing CAR block for resource '{rpath}'", rpath
            )
        referenced.add(cid)
        blob = parsed.raw_blocks[cid]
        ct = entry.get("content-type", "application/octet-stream")
        if rpath == "/" and media_type_essence(str(ct)) != "text/html":
            raise TileKitError("invalid_root_mime", f"root '/' must be text/html, got '{ct}'", "/")
        resources_out.append(
            {
                "path": rpath,
                "cid": cid.to_string(),
                "bytes": len(blob),
                "content_type": ct,
            }
        )

    unreferenced = [cid.to_string() for cid in parsed.raw_blocks if cid not in referenced]
    if unreferenced:
        raise TileKitError(
            "unreferenced_block", f"CAR contains {len(unreferenced)} unreferenced block(s)"
        )

    meta_clean = {
        k: _to_json_friendly(v)
        for k, v in manifest.items()
        if k not in ("resources", "version", "roots")
    }
    return {
        "ok": True,
        "file": str(in_path),
        "car_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "manifest_cid": parsed.manifest_cid.to_string(),
        "manifest_bytes": len(parsed.manifest_bytes),
        "inline_header": parsed.inline_header,
        "manifest": meta_clean,
        "resource_count": len(resources_out),
        "unique_blocks": len(parsed.raw_blocks),
        "total_unique_bytes": sum(len(b) for b in parsed.raw_blocks.values()),
        "resources": resources_out,
    }


def cmd_unpack(args: argparse.Namespace) -> dict[str, Any]:
    _in_path, raw = _read_car_file_bounded(args.tile)
    raw_out = Path(args.output)
    if raw_out.is_symlink():
        raise TileKitError(
            "symlink_forbidden", f"output directory must not be a symlink: {args.output}"
        )
    out_dir = raw_out.resolve()
    if out_dir.exists() and any(out_dir.iterdir()) and not args.force:
        raise TileKitError(
            "target_not_empty",
            f"output directory '{args.output}' is not empty (pass --force to overwrite)",
        )
    parsed = parse_car_v1(raw)
    manifest = parsed.manifest
    res_map = manifest.get("resources")
    if not isinstance(res_map, dict) or "/" not in res_map:
        raise TileKitError("missing_root", "manifest missing resources map or '/' entry")
    if len(res_map) > DEFAULT_MAX_RESOURCE_COUNT:
        raise TileKitError(
            "too_many_resources",
            f"manifest lists {len(res_map)} resources (max {DEFAULT_MAX_RESOURCE_COUNT})",
        )

    # Pre-flight validation of every resource path, collision, root MIME, and total extracted bytes
    planned: list[tuple[str, str, CidLink, dict[str, Any]]] = []
    seen_lower_rels: set[str] = set()
    all_dir_prefixes: set[str] = set()
    all_file_rels: set[str] = set()
    referenced: set[CidLink] = set()
    total_extracted_bytes = 0

    for rpath in sorted(res_map.keys()):
        perr = validate_resource_path(rpath)
        if perr:
            raise TileKitError(perr[0], perr[1], rpath)
        if rpath.lower() in ("/index.html", "/manifest.json"):
            raise TileKitError(
                "duplicate_path",
                f"resource path '{rpath}' collides with reserved source file during unpack",
                rpath,
            )
        entry = res_map[rpath]
        cid = _extract_src_cid(entry)
        if cid not in parsed.raw_blocks:
            raise TileKitError(
                "missing_resource", f"missing CAR block for resource '{rpath}'", rpath
            )
        ct = str(entry.get("content-type") or "application/octet-stream")
        if rpath == "/" and media_type_essence(ct) != "text/html":
            raise TileKitError("invalid_root_mime", f"root '/' must be text/html, got '{ct}'", "/")
        rel = "index.html" if rpath == "/" else rpath.lstrip("/")
        rel_lower = rel.lower()
        if rel_lower in seen_lower_rels:
            raise TileKitError("duplicate_path", f"case-colliding resource path: '{rpath}'", rpath)
        seen_lower_rels.add(rel_lower)
        all_file_rels.add(rel_lower)
        parts = rel_lower.split("/")
        for idx_p in range(1, len(parts)):
            all_dir_prefixes.add("/".join(parts[:idx_p]))
        total_extracted_bytes += len(parsed.raw_blocks[cid])
        if total_extracted_bytes > DEFAULT_MAX_TOTAL_BYTES:
            raise TileKitError(
                "package_too_large",
                f"unpacked bytes exceed {DEFAULT_MAX_TOTAL_BYTES} byte safety cap",
            )
        referenced.add(cid)
        planned.append((rpath, rel, cid, entry))

    if all_file_rels & all_dir_prefixes:
        raise TileKitError("invalid_path", "resource paths contain file/directory collision")
    if len(referenced) != len(parsed.raw_blocks):
        raise TileKitError("unreferenced_block", "CAR contains unreferenced block(s)")

    out_dir.mkdir(parents=True, exist_ok=True)
    # Check every planned destination + manifest.json for symlink escapes before writing any file
    destinations: list[tuple[str, str, Path, CidLink, dict[str, Any]]] = []
    for rpath, rel, cid, entry in planned:
        dest = _assert_no_symlink_in_path(out_dir, rel)
        destinations.append((rpath, rel, dest, cid, entry))
    manifest_dest = _assert_no_symlink_in_path(out_dir, "manifest.json")

    written: list[str] = []
    manifest_resources_override: dict[str, dict[str, str]] = {}
    for rpath, rel, dest, cid, entry in destinations:
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(parsed.raw_blocks[cid])
        written.append(rel)

        extra = {k: v for k, v in entry.items() if k != "src" and isinstance(v, str)}
        guessed_ct = guess_content_type(dest)
        if any(k != "content-type" for k in extra) or extra.get("content-type") != guessed_ct:
            manifest_resources_override[rpath] = extra

    clean_manifest = {
        k: _to_json_friendly(v)
        for k, v in manifest.items()
        if k not in ("resources", "version", "roots")
    }
    if manifest_resources_override:
        clean_manifest["resources"] = manifest_resources_override
    manifest_dest.write_text(json.dumps(clean_manifest, indent=2) + "\n", encoding="utf-8")
    written.append("manifest.json")

    return {
        "ok": True,
        "manifest_cid": parsed.manifest_cid.to_string(),
        "output": str(out_dir),
        "files": sorted(written),
    }


def cmd_icon(args: argparse.Namespace) -> dict[str, Any]:
    out_path = Path(args.output).resolve()
    png = render_icon_png(
        size=args.size,
        bg_hex=args.bg,
        fg_hex=args.fg,
        text=args.text,
        shape=args.shape,
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(png)
    return {
        "ok": True,
        "output": str(out_path),
        "bytes": len(png),
        "size": f"{args.size}x{args.size}",
        "sha256": hashlib.sha256(png).hexdigest(),
    }


# ============================================================================
# Local Preview Host (tp-data, tp-size, tp-link + CSP + --mock-handler)
# ============================================================================


def _build_data_js(promise_reply: bool) -> str:
    pr = "true" if promise_reply else "false"
    return f"""// Local preview mock for /.well-known/web-tiles/data.js (DASL tp-data)
const handlers = new Set();
let listening = false;
let es = null;

function dispatch(payload) {{
  for (const fn of [...handlers]) {{
    try {{ fn(structuredClone(payload)); }} catch (err) {{ console.error('tp-data handler error:', err); }}
  }}
}}

export function addDataHandler(fn) {{
  if (typeof fn === 'function') handlers.add(fn);
}}

export function removeDataHandler(fn) {{
  handlers.delete(fn);
}}

export function listen() {{
  if (listening) return;
  listening = true;
  es = new EventSource('/__preview/stream');
  es.onmessage = (ev) => {{
    try {{
      const msg = JSON.parse(ev.data);
      dispatch(msg.payload);
    }} catch (err) {{
      console.error('tp-data stream parse error:', err);
    }}
  }};
  let sentReady = false;
  const sendReady = () => {{
    if (sentReady) return;
    sentReady = true;
    fetch('/__preview/ready', {{
      method: 'POST',
      headers: {{ 'content-type': 'application/json' }},
      body: JSON.stringify({{ direct: true }}),
    }})
      .then((res) => res.json().catch(() => ({{}})))
      .then((body) => {{
        if (Array.isArray(body.replies)) {{
          for (const reply of body.replies) dispatch(reply);
        }}
      }})
      .catch(() => {{}});
  }};
  es.onopen = sendReady;
  setTimeout(sendReady, 250);
}}

export function sendData(payload) {{
  const cloned = structuredClone(payload);
  const req = fetch('/__preview/data', {{
    method: 'POST',
    headers: {{ 'content-type': 'application/json' }},
    body: JSON.stringify({{ payload: cloned }}),
  }}).then(async (res) => {{
    const body = await res.json().catch(() => ({{}}));
    if (Array.isArray(body.replies)) {{
      for (const reply of body.replies) dispatch(reply);
      if ({pr} && body.replies.length > 0) return structuredClone(body.replies[0]);
    }}
    return undefined;
  }});
  if ({pr}) return req;
  req.catch(() => {{}});
  return undefined;
}}
"""


def _build_size_js(sizing: dict[str, Any]) -> str:
    init_w = int(sizing.get("width", 480)) if isinstance(sizing.get("width"), int) else 480
    init_h = int(sizing.get("height", 360)) if isinstance(sizing.get("height"), int) else 360
    min_w = int(sizing.get("minWidth", 48)) if isinstance(sizing.get("minWidth"), int) else 48
    min_h = int(sizing.get("minHeight", 48)) if isinstance(sizing.get("minHeight"), int) else 48
    max_w = int(sizing.get("maxWidth", 1280)) if isinstance(sizing.get("maxWidth"), int) else 1280
    max_h = int(sizing.get("maxHeight", 2400)) if isinstance(sizing.get("maxHeight"), int) else 2400
    return f"""// Local preview mock for /.well-known/web-tiles/size.js (DASL tp-size)
const handlers = new Set();
const limits = {{ minWidth: {min_w}, minHeight: {min_h}, maxWidth: {max_w}, maxHeight: {max_h} }};
let current = {{ width: {init_w}, height: {init_h}, limits }};

function clamp(val, lo, hi) {{
  return Math.max(lo, Math.min(hi, Math.round(val)));
}}

export function addSizeHandler(fn) {{
  if (typeof fn === 'function') handlers.add(fn);
}}

export function removeSizeHandler(fn) {{
  handlers.delete(fn);
}}

export function listen() {{
  fetch('/__preview/event', {{
    method: 'POST',
    headers: {{ 'content-type': 'application/json' }},
    body: JSON.stringify({{ protocol: 'size', kind: 'ready', payload: current }}),
  }}).catch(() => {{}});
  for (const fn of [...handlers]) {{
    try {{ fn(structuredClone(current)); }} catch (err) {{ console.error(err); }}
  }}
}}

export async function requestSize(req = {{}}) {{
  const nextW = typeof req.width === 'number' ? clamp(req.width, limits.minWidth, limits.maxWidth) : current.width;
  const nextH = typeof req.height === 'number' ? clamp(req.height, limits.minHeight, limits.maxHeight) : current.height;
  current = {{ width: nextW, height: nextH, limits }};
  await fetch('/__preview/event', {{
    method: 'POST',
    headers: {{ 'content-type': 'application/json' }},
    body: JSON.stringify({{ protocol: 'size', kind: 'request', payload: {{ requested: req, granted: current }} }}),
  }}).catch(() => {{}});
  for (const fn of [...handlers]) {{
    try {{ fn(structuredClone(current)); }} catch (err) {{ console.error(err); }}
  }}
  return structuredClone(current);
}}

export function fitContent(opts = {{ height: true }}) {{
  const wantW = Boolean(opts && opts.width);
  const wantH = opts && 'height' in opts ? Boolean(opts.height) : true;
  const measure = () => {{
    const rect = document.documentElement.getBoundingClientRect();
    const req = {{}};
    if (wantW) req.width = Math.ceil(rect.width);
    if (wantH) req.height = Math.ceil(rect.height);
    if (Object.keys(req).length) requestSize(req);
  }};
  const ro = typeof ResizeObserver === 'function' ? new ResizeObserver(measure) : null;
  if (ro) ro.observe(document.documentElement);
  measure();
  return () => {{ if (ro) ro.disconnect(); }};
}}
"""


def _build_link_js(allow_links: bool) -> str:
    opened_str = "true" if allow_links else "false"
    return f"""// Local preview mock for /.well-known/web-tiles/link.js (DASL tp-link)
export async function openLink(url) {{
  if (typeof url !== 'string' || !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(url)) {{
    throw new TypeError('openLink requires an absolute URL');
  }}
  await fetch('/__preview/event', {{
    method: 'POST',
    headers: {{ 'content-type': 'application/json' }},
    body: JSON.stringify({{ protocol: 'link', kind: 'open', payload: {{ url, opened: {opened_str} }} }}),
  }}).catch(() => {{}});
  return {{ opened: {opened_str} }};
}}
"""


class _MockSubprocess:
    """Line-delimited JSON subprocess bridge for --mock-handler."""

    def __init__(self, script_path: str, extra_args: list[str], timeout_sec: float = 10.0) -> None:
        p = Path(script_path).resolve()
        if not p.is_file():
            raise TileKitError(
                "missing_mock_handler", f"mock handler file not found: {script_path}"
            )
        if p.suffix == ".py":
            cmd = [sys.executable, str(p), *extra_args]
        elif p.suffix in (".mjs", ".js"):
            cmd = ["node", str(p), *extra_args]
        else:
            cmd = [str(p), *extra_args]
        self._timeout = timeout_sec
        self._lock = threading.Lock()
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            bufsize=1,
        )

    def call(self, event_obj: dict[str, Any]) -> list[Any]:
        with self._lock:
            if (
                self._proc.poll() is not None
                or self._proc.stdin is None
                or self._proc.stdout is None
            ):
                return []
            try:
                self._proc.stdin.write(json.dumps(event_obj) + "\n")
                self._proc.stdin.flush()
            except OSError:
                return []
            try:
                ready, _, _ = select.select([self._proc.stdout], [], [], self._timeout)
                if not ready:
                    return []
            except (OSError, ValueError):
                pass
            line = self._proc.stdout.readline()
            if not line:
                return []
            try:
                resp = json.loads(line)
            except json.JSONDecodeError:
                return []
            if isinstance(resp, dict):
                if isinstance(resp.get("replies"), list):
                    return resp["replies"]
                if "reply" in resp:
                    return [resp["reply"]]
            return []

    def close(self) -> None:
        if self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self._proc.kill()


def _eval_mock_data(mock_cfg: Any, event_name: str, payload: Any = None) -> list[Any]:
    if mock_cfg is None:
        return []
    if event_name == "ready":
        if isinstance(mock_cfg, dict) and (
            "on_ready" in mock_cfg or "responses" in mock_cfg or "echo" in mock_cfg
        ):
            on_ready = mock_cfg.get("on_ready")
            if isinstance(on_ready, list):
                return list(on_ready)
            if on_ready is not None:
                return [on_ready]
            return []
        return [mock_cfg]
    if event_name == "data" and isinstance(mock_cfg, dict):
        responses = mock_cfg.get("responses")
        if isinstance(responses, dict) and isinstance(payload, dict):
            for key_field in ("op", "type", "action", "method"):
                kval = payload.get(key_field)
                if isinstance(kval, str) and kval in responses:
                    reply = json.loads(json.dumps(responses[kval]))
                    if "id" in payload and isinstance(reply, dict) and "id" not in reply:
                        reply["id"] = payload["id"]
                    return [reply]
        if mock_cfg.get("echo"):
            return [{"echo": payload}]
    return []


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def cmd_preview(args: argparse.Namespace) -> None:
    tile_dir = Path(args.dir).resolve()
    loaded = load_tile_directory(tile_dir, allow_git=True)
    by_path = {lf.resource_path: lf for lf in loaded.files}
    if "/" not in by_path:
        raise TileKitError("missing_root", "index.html is required to preview a tile")

    locked_mode = bool(args.locked or args.strict)
    sizing = (
        loaded.manifest.get("sizing") if isinstance(loaded.manifest.get("sizing"), dict) else {}
    )

    mock_data_cfg: Any = None
    if args.mock_data:
        try:
            mock_data_cfg = json.loads(Path(args.mock_data).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise TileKitError(
                "invalid_mock_data", f"failed to load --mock-data '{args.mock_data}': {exc}"
            ) from exc

    mock_proc: _MockSubprocess | None = None
    if args.mock_handler:
        mock_proc = _MockSubprocess(args.mock_handler, args.handler_args or [])

    events: list[dict[str, Any]] = []
    events_lock = threading.Lock()
    sse_clients: list[queue.Queue[str]] = []
    sse_lock = threading.Lock()
    max_events = 1000
    max_post_bytes = 1024 * 1024
    loopback_hosts = {"127.0.0.1", "localhost", "::1"}
    is_loopback = args.host in loopback_hosts
    allowed_resource_headers = (LOCKED_ALLOWED_HEADERS if locked_mode else DASL_ALLOWED_HEADERS) - {
        "content-security-policy",
        "content-encoding",
        "content-type",
    }

    def _safe_header_token(val: str) -> bool:
        return not any(ch in val for ch in ("\r", "\n", "\x00"))

    def record_event(ev: dict[str, Any]) -> None:
        ev["ts"] = time.time()
        with events_lock:
            events.append(ev)
            if len(events) > max_events:
                del events[: len(events) - max_events]

    def broadcast(payload: Any) -> None:
        msg = f"data: {json.dumps({'payload': payload}, allow_nan=False)}\n\n"
        with sse_lock:
            for q in list(sse_clients):
                with contextlib.suppress(queue.Full):
                    q.put_nowait(msg)

    csp = (
        "default-src 'self' blob: data:; "
        "script-src 'self' blob: data: 'unsafe-inline' 'unsafe-eval'; "
        "style-src 'self' blob: data: 'unsafe-inline'; "
        "connect-src 'self'; "
        "worker-src 'none'; "
        "frame-src 'self' blob: data:; "
        "form-action 'self'; "
        "manifest-src 'none'; "
        "object-src 'none'; "
        "base-uri 'self'"
        if locked_mode
        else "default-src 'self' blob: data:; "
        "script-src 'self' blob: data: 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval'; "
        "style-src 'self' blob: data: 'unsafe-inline'; "
        "connect-src 'self' blob: data:; "
        "frame-src 'self' blob: data:; "
        "form-action 'self'; "
        "manifest-src 'none'; "
        "object-src 'none'; "
        "base-uri 'self'"
    )

    data_js_bytes = _build_data_js(promise_reply=args.promise_reply).encode("utf-8")
    size_js_bytes = _build_size_js(sizing).encode("utf-8")
    link_js_bytes = _build_link_js(allow_links=args.allow_links).encode("utf-8")
    bound_port = 0

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *log_args: Any) -> None:
            if args.verbose:
                sys.stderr.write(f"[preview] {fmt % log_args}\n")

        def _check_host_header(self) -> bool:
            if not is_loopback:
                return True
            host_hdr = (self.headers.get("Host") or "").strip()
            if not host_hdr:
                return False
            parsed_h = urllib.parse.urlsplit(f"http://{host_hdr}")
            return (parsed_h.hostname or "").lower() in loopback_hosts

        def _check_post_origin_and_ct(self) -> tuple[bool, int, bytes]:
            origin = (self.headers.get("Origin") or "").strip()
            if origin:
                po = urllib.parse.urlsplit(origin)
                if po.scheme != "http" or (po.hostname or "").lower() not in loopback_hosts:
                    return (
                        False,
                        403,
                        b'{"ok":false,"error":"cross-origin POST rejected"}',
                    )
                if po.port != bound_port:
                    return (
                        False,
                        403,
                        b'{"ok":false,"error":"cross-origin POST port mismatch"}',
                    )
            ct = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ct and ct != "application/json":
                return (
                    False,
                    415,
                    b'{"ok":false,"error":"Content-Type must be application/json"}',
                )
            return True, 200, b""

        def _send_bytes(
            self,
            status: int,
            body: bytes,
            content_type: str,
            extra_headers: dict[str, str] | None = None,
            apply_tile_policy: bool = True,
        ) -> None:
            safe_ct = (
                content_type if _safe_header_token(content_type) else "application/octet-stream"
            )
            self.send_response(status)
            self.send_header("Content-Type", safe_ct)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for hk, hv in extra_headers.items():
                    hkl = hk.lower()
                    if (
                        hkl in allowed_resource_headers
                        and _safe_header_token(hk)
                        and _safe_header_token(hv)
                        and hkl not in ("referrer-policy", "x-content-type-options")
                    ):
                        self.send_header(hk, hv)
            if apply_tile_policy:
                self.send_header("Content-Security-Policy", csp)
                self.send_header("Connection-Allowlist", "(response-origin)")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-DNS-Prefetch-Control", "off")
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> tuple[bool, int, Any]:
            if (self.headers.get("Transfer-Encoding") or "").lower().strip():
                self.close_connection = True
                return False, 411, b'{"ok":false,"error":"Transfer-Encoding not supported"}'
            raw_len = (self.headers.get("Content-Length") or "0").strip()
            try:
                length = int(raw_len)
            except ValueError:
                self.close_connection = True
                return False, 400, b'{"ok":false,"error":"invalid Content-Length"}'
            if length < 0 or length > max_post_bytes:
                self.close_connection = True
                return False, 413, b'{"ok":false,"error":"request body too large"}'
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                parsed_body = json.loads(raw.decode("utf-8") or "{}")
            except (UnicodeDecodeError, json.JSONDecodeError):
                return False, 400, b'{"ok":false,"error":"invalid JSON body"}'
            if not isinstance(parsed_body, dict):
                return False, 400, b'{"ok":false,"error":"JSON body must be an object"}'
            return True, 200, parsed_body

        def do_GET(self) -> None:
            if not self._check_host_header():
                self._send_bytes(
                    403,
                    b'{"ok":false,"error":"forbidden Host header"}',
                    "application/json",
                    apply_tile_policy=False,
                )
                return
            parsed = urllib.parse.urlsplit(self.path)
            rpath = parsed.path

            if rpath == "/__preview/status":
                with events_lock:
                    ecount = len(events)
                with sse_lock:
                    ccount = len(sse_clients)
                payload = json.dumps(
                    {
                        "ok": True,
                        "dir": str(tile_dir),
                        "locked": locked_mode,
                        "events_count": ecount,
                        "clients": ccount,
                    }
                ).encode("utf-8")
                self._send_bytes(200, payload, "application/json", apply_tile_policy=False)
                return

            if rpath == "/__preview/events":
                with events_lock:
                    payload = json.dumps(events).encode("utf-8")
                self._send_bytes(200, payload, "application/json", apply_tile_policy=False)
                return

            if rpath == "/__preview/stream":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                q: queue.Queue[str] = queue.Queue(maxsize=256)
                with sse_lock:
                    sse_clients.append(q)
                try:
                    self.wfile.write(b": connected\n\n")
                    self.wfile.flush()
                    while True:
                        try:
                            msg = q.get(timeout=15)
                            self.wfile.write(msg.encode("utf-8"))
                            self.wfile.flush()
                        except queue.Empty:
                            self.wfile.write(b": ping\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    with sse_lock:
                        if q in sse_clients:
                            sse_clients.remove(q)
                return

            if rpath == "/.well-known/web-tiles/data.js":
                self._send_bytes(200, data_js_bytes, "text/javascript; charset=utf-8")
                return
            if rpath == "/.well-known/web-tiles/size.js":
                self._send_bytes(200, size_js_bytes, "text/javascript; charset=utf-8")
                return
            if rpath == "/.well-known/web-tiles/link.js":
                self._send_bytes(200, link_js_bytes, "text/javascript; charset=utf-8")
                return
            if rpath.lower().startswith(RESERVED_PREFIX_LOWER + "/"):
                self._send_bytes(
                    404, b"Unknown web-tiles protocol module", "text/plain; charset=utf-8"
                )
                return

            if locked_mode and parsed.query:
                self._send_bytes(
                    400,
                    b"query strings are disabled in locked preview mode",
                    "text/plain; charset=utf-8",
                )
                return

            # Reload from disk on each GET so live edits reflect immediately
            try:
                fresh = load_tile_directory(tile_dir, allow_git=True)
                fresh_map = {lf.resource_path: lf for lf in fresh.files}
            except TileKitError:
                fresh_map = by_path

            lf = fresh_map.get(rpath)
            if lf is None:
                self._send_bytes(
                    404, f"Not found in tile: {rpath}".encode(), "text/plain; charset=utf-8"
                )
                return
            self._send_bytes(200, lf.data, lf.content_type, extra_headers=lf.headers)

        def do_POST(self) -> None:
            if not self._check_host_header():
                self.close_connection = True
                self._send_bytes(
                    403,
                    b'{"ok":false,"error":"forbidden Host header"}',
                    "application/json",
                    apply_tile_policy=False,
                )
                return
            ok_origin, st_origin, err_origin = self._check_post_origin_and_ct()
            if not ok_origin:
                self.close_connection = True
                self._send_bytes(st_origin, err_origin, "application/json", apply_tile_policy=False)
                return
            rpath = urllib.parse.urlsplit(self.path).path
            ok_body, st_body, body = self._read_json_body()
            if not ok_body:
                self._send_bytes(st_body, body, "application/json", apply_tile_policy=False)
                return
            if rpath == "/__preview/ready":
                record_event({"protocol": "data", "kind": "ready"})
                replies = (
                    mock_proc.call({"event": "ready"})
                    if mock_proc is not None
                    else _eval_mock_data(mock_data_cfg, "ready")
                )
                if not (isinstance(body, dict) and body.get("direct")):
                    for r in replies:
                        broadcast(r)
                self._send_bytes(
                    200,
                    json.dumps({"ok": True, "pushed": len(replies), "replies": replies}).encode(
                        "utf-8"
                    ),
                    "application/json",
                    apply_tile_policy=False,
                )
                return

            if rpath == "/__preview/data":
                payload = body.get("payload") if isinstance(body, dict) else None
                record_event({"protocol": "data", "kind": "data", "payload": payload})
                replies = (
                    mock_proc.call({"event": "data", "payload": payload})
                    if mock_proc is not None
                    else _eval_mock_data(mock_data_cfg, "data", payload)
                )
                self._send_bytes(
                    200,
                    json.dumps({"ok": True, "replies": replies}).encode("utf-8"),
                    "application/json",
                    apply_tile_policy=False,
                )
                return

            if rpath == "/__preview/send":
                payload = body.get("payload", body) if isinstance(body, dict) else body
                record_event({"protocol": "host", "kind": "send", "payload": payload})
                broadcast(payload)
                self._send_bytes(200, b'{"ok":true}', "application/json", apply_tile_policy=False)
                return

            if rpath == "/__preview/event":
                record_event(body if isinstance(body, dict) else {"payload": body})
                self._send_bytes(200, b'{"ok":true}', "application/json", apply_tile_policy=False)
                return

            if rpath == "/__preview/clear":
                with events_lock:
                    events.clear()
                self._send_bytes(200, b'{"ok":true}', "application/json", apply_tile_policy=False)
                return

            self._send_bytes(
                404,
                b'{"ok":false,"error":"not found"}',
                "application/json",
                apply_tile_policy=False,
            )

    server = _ThreadingHTTPServer((args.host, args.port), Handler)
    bound_host, bound_port = server.server_address[:2]
    url = f"http://{bound_host}:{bound_port}/"

    info = {
        "ok": True,
        "url": url,
        "port": bound_port,
        "dir": str(tile_dir),
        "locked": locked_mode,
        "protocols": ["data.js", "size.js", "link.js"],
    }
    if args.json:
        print(json.dumps(info), flush=True)
    else:
        print(f"Previewing {tile_dir} at {url} (locked={locked_mode})", flush=True)

    stop_event = threading.Event()

    def _handle_sig(_signum: int, _frame: Any) -> None:
        stop_event.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        if mock_proc is not None:
            mock_proc.close()


# ============================================================================
# CLI Wiring
# ============================================================================


def _emit(payload: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2))
        return
    if not payload.get("ok"):
        if "error" in payload:
            print(f"ERROR: {payload['error']}", file=sys.stderr)
        for err in payload.get("errors", []):
            loc = f" [{err['path']}]" if err.get("path") else ""
            print(f"  ERROR ({err['code']}){loc}: {err['message']}", file=sys.stderr)
        for warn in payload.get("warnings", []):
            loc = f" [{warn['path']}]" if warn.get("path") else ""
            print(f"  WARN  ({warn['code']}){loc}: {warn['message']}", file=sys.stderr)
        return
    for k, v in payload.items():
        if k in ("ok", "errors", "warnings", "left_out", "resources", "manifest"):
            continue
        print(f"{k}: {v}")
    if payload.get("resources"):
        print("resources:")
        for r in payload["resources"]:
            print(f"  {r['path']} ({r['bytes']} B, {r['content_type']}) {r['cid']}")
    for warn in payload.get("warnings", []):
        loc = f" [{warn['path']}]" if warn.get("path") else ""
        print(f"  WARN ({warn['code']}){loc}: {warn['message']}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tile-kit",
        description="Zero-dependency DASL Web Tiles authoring, validation, preview, and CARv1 packaging CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Scaffold a new DASL Web Tile directory")
    p_init.add_argument("dir", help="Target directory to create or populate")
    p_init.add_argument("--name", default="My Tile", help="Tile display name (default: 'My Tile')")
    p_init.add_argument("--description", default=None, help="Short tile description")
    p_init.add_argument("--theme-color", default=None, help="Hex theme_color (#RRGGBB)")
    p_init.add_argument("--bg-color", default=None, help="Hex background_color (#RRGGBB)")
    p_init.add_argument(
        "--icon-text", default=None, help="1-3 character label for generated /icon.png"
    )
    p_init.add_argument("--template", default=None, help="Custom starter template directory")
    p_init.add_argument(
        "--force", action="store_true", help="Allow scaffolding into a non-empty directory"
    )
    p_init.add_argument("--json", action="store_true", help="Emit JSON output")

    p_val = sub.add_parser(
        "validate", help="Validate a tile directory against DASL or locked-view rules"
    )
    p_val.add_argument("dir", help="Tile source directory")
    p_val.add_argument(
        "--profile",
        choices=["dasl", "locked"],
        default="dasl",
        help="Validation profile (default: dasl)",
    )
    p_val.add_argument(
        "--rules", default=None, help="Optional JSON rules file for custom host constraints"
    )
    p_val.add_argument(
        "--strict", action="store_true", help="Treat warnings as validation failures"
    )
    p_val.add_argument(
        "--max-total",
        type=int,
        default=None,
        help="Override max total resource bytes (per-path in locked, unique in dasl)",
    )
    p_val.add_argument(
        "--max-asset", type=int, default=None, help="Override max single resource bytes"
    )
    p_val.add_argument(
        "--max-resources", type=int, default=None, help="Override max resource count"
    )
    p_val.add_argument("--json", action="store_true", help="Emit JSON output")

    p_pack = sub.add_parser(
        "pack", help="Validate and pack a tile directory into a deterministic .tile CARv1 file"
    )
    p_pack.add_argument("dir", help="Tile source directory")
    p_pack.add_argument(
        "-o", "--output", "--out", dest="output", required=True, help="Output .tile file path"
    )
    p_pack.add_argument(
        "--profile",
        choices=["dasl", "locked"],
        default="dasl",
        help="Validation profile (default: dasl)",
    )
    p_pack.add_argument("--rules", default=None, help="Optional JSON rules file")
    p_pack.add_argument(
        "--strict", action="store_true", help="Treat warnings as errors before packing"
    )
    p_pack.add_argument(
        "--force", action="store_true", help="Allow packing a directory containing .git"
    )
    p_pack.add_argument(
        "--max-total",
        type=int,
        default=None,
        help="Override max total resource bytes (per-path in locked, unique in dasl)",
    )
    p_pack.add_argument(
        "--max-asset", type=int, default=None, help="Override max single resource bytes"
    )
    p_pack.add_argument(
        "--max-resources", type=int, default=None, help="Override max resource count"
    )
    p_pack.add_argument("--json", action="store_true", help="Emit JSON output")

    p_insp = sub.add_parser(
        "inspect", help="Verify CID checksums and inspect a .tile CARv1 archive"
    )
    p_insp.add_argument("tile", help="Path to .tile file")
    p_insp.add_argument(
        "--verify", action="store_true", help="Verify all block CIDs (always verified)"
    )
    p_insp.add_argument("--json", action="store_true", help="Emit JSON output")

    p_unp = sub.add_parser(
        "unpack", help="Verify and extract a .tile archive into a source directory"
    )
    p_unp.add_argument("tile", help="Path to .tile file")
    p_unp.add_argument(
        "-o", "--output", "--out", dest="output", required=True, help="Destination directory"
    )
    p_unp.add_argument(
        "--force", action="store_true", help="Allow extracting into a non-empty directory"
    )
    p_unp.add_argument("--json", action="store_true", help="Emit JSON output")

    p_icon = sub.add_parser("icon", help="Generate a raster PNG icon using pure stdlib zlib")
    p_icon.add_argument("output", help="Output PNG path")
    p_icon.add_argument("--text", default=None, help="Optional 1-3 character ASCII label")
    p_icon.add_argument("--bg", default="#1D4ED8", help="Background hex color (default: #1D4ED8)")
    p_icon.add_argument("--fg", default="#FFFFFF", help="Foreground hex color (default: #FFFFFF)")
    p_icon.add_argument(
        "--size", type=int, default=128, help="Square dimension in px (32..1024, default: 128)"
    )
    p_icon.add_argument(
        "--shape",
        choices=["grid", "circle"],
        default="grid",
        help="Geometric motif when --text is omitted",
    )
    p_icon.add_argument("--json", action="store_true", help="Emit JSON output")

    p_prev = sub.add_parser(
        "preview", help="Run a localhost DASL Web Tile mock host with protocol modules"
    )
    p_prev.add_argument("dir", help="Tile source directory")
    p_prev.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    p_prev.add_argument(
        "--port", type=int, default=0, help="Port to bind (0 selects an ephemeral port)"
    )
    p_prev.add_argument(
        "--strict",
        action="store_true",
        help="Apply hardened locked-view CSP and disallow query strings",
    )
    p_prev.add_argument("--locked", action="store_true", help="Alias for --strict")
    p_prev.add_argument(
        "--promise-reply",
        action="store_true",
        help="Also resolve sendData() with first reply to test settle-once clients",
    )
    p_prev.add_argument(
        "--allow-links", action="store_true", help="Have openLink() resolve { opened: true }"
    )
    p_prev.add_argument("--mock-data", default=None, help="JSON fixture file for tp-data responses")
    p_prev.add_argument(
        "--mock-handler", default=None, help="Executable/script speaking NDJSON for tp-data"
    )
    p_prev.add_argument("--verbose", action="store_true", help="Log HTTP requests to stderr")
    p_prev.add_argument("--json", action="store_true", help="Print startup metadata as JSON")

    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    handler_args: list[str] = []
    if "--" in raw_argv:
        sep_idx = raw_argv.index("--")
        handler_args = raw_argv[sep_idx + 1 :]
        raw_argv = raw_argv[:sep_idx]

    parser = build_parser()
    args = parser.parse_args(raw_argv)
    if args.command == "preview":
        args.handler_args = handler_args

    try:
        if args.command == "preview":
            cmd_preview(args)
            return 0
        dispatch = {
            "init": cmd_init,
            "validate": cmd_validate,
            "pack": cmd_pack,
            "inspect": cmd_inspect,
            "unpack": cmd_unpack,
            "icon": cmd_icon,
        }
        result = dispatch[args.command](args)
        _emit(result, bool(getattr(args, "json", False)))
        return 0 if result.get("ok") else 1
    except TileKitError as exc:
        err_payload = {"ok": False, "error": exc.message, "code": exc.code}
        if exc.path:
            err_payload["path"] = exc.path
        _emit(err_payload, bool(getattr(args, "json", False)))
        return 1


if __name__ == "__main__":
    sys.exit(main())
