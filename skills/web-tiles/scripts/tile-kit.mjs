#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 sol pbc

/**
 * Zero-dependency DASL Web Tiles CLI (Node 18+ stdlib only).
 * Mirrors tile-kit.py subcommands, flags, exit codes, and JSON schema.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import readline from 'node:readline';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// ============================================================================
// Constants & Limits
// ============================================================================

const DASL_CID_BYTES = 36;
const DASL_CID_STR_LEN = 59;
const CODEC_RAW = 0x55;
const CODEC_DRISL = 0x71;

const DEFAULT_MAX_MANIFEST_BYTES = 1_048_576;
const DEFAULT_MAX_RESOURCE_COUNT = 256;
const DEFAULT_MAX_ASSET_BYTES = 8 * 1024 * 1024;
const DEFAULT_MAX_TOTAL_BYTES = 32 * 1024 * 1024;
const LOCKED_MAX_RESOURCE_COUNT = 128;
const LOCKED_MAX_ASSET_BYTES = 1024 * 1024;
const LOCKED_MAX_TOTAL_BYTES = 4 * 1024 * 1024;
const DEFAULT_MAX_ICON_BYTES = 256 * 1024;
const DEFAULT_MAX_ICON_DIM = 1024;
const MAX_DRISL_DEPTH = 32;
const MAX_PATH_BYTES = 512;
const MAX_HEADER_VALUE_BYTES = 4096;
const MAX_ICON_COUNT = 16;
const LOCKED_PATH_RE = /^[A-Za-z0-9/._~-]+$/;

const DASL_ALLOWED_HEADERS = new Set([
  'content-disposition',
  'content-language',
  'content-security-policy',
  'content-type',
  'link',
  'permissions-policy',
  'referrer-policy',
  'service-worker-allowed',
  'sourcemap',
  'speculation-rules',
  'supports-loading-mode',
  'x-content-type-options',
]);

const LOCKED_ALLOWED_HEADERS = new Set([
  'content-disposition',
  'content-language',
  'content-security-policy',
  'content-type',
  'permissions-policy',
  'referrer-policy',
  'sourcemap',
  'speculation-rules',
  'x-content-type-options',
]);

const RESERVED_PREFIX_LOWER = '/.well-known/web-tiles';
const WASM_MAGIC = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
const WASM_API_RE =
  /(?<![A-Za-z0-9_$])WebAssembly\s*\.\s*(?:instantiateStreaming|instantiate|compileStreaming|compile|validate|Module|Instance|Memory|Table|Global)(?![A-Za-z0-9_$])/;
const HEX_COLOR_RE = /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/;
const SIZING_FIT_VALUES = new Set(['none', 'width', 'height', 'both']);

const MIME_MAP = {
  '.html': 'text/html; charset=utf-8',
  '.htm': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.gif': 'image/gif',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.ttf': 'font/ttf',
  '.otf': 'font/otf',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
  '.wasm': 'application/wasm',
  '.mp3': 'audio/mpeg',
  '.wav': 'audio/wav',
  '.ogg': 'audio/ogg',
  '.mp4': 'video/mp4',
  '.webm': 'video/webm',
  '.csv': 'text/csv; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
};

const TEXT_EXTENSIONS = new Set([
  '.html',
  '.htm',
  '.css',
  '.js',
  '.mjs',
  '.json',
  '.svg',
  '.txt',
  '.md',
  '.xml',
  '.csv',
]);

class TileKitError extends Error {
  constructor(code, message, resourcePath = null) {
    super(message);
    this.code = code;
    this.resourcePath = resourcePath;
  }
}

// ============================================================================
// Base32 (RFC 4648 lower nopad) & DASL CIDv1
// ============================================================================

const B32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';
const B32_LOOKUP = new Map([...B32_ALPHABET].map((ch, idx) => [ch, idx]));

function base32Encode(buf) {
  let out = '';
  let bits = 0;
  let value = 0;
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += B32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

function base32Decode(str) {
  const bytes = [];
  let bits = 0;
  let value = 0;
  for (const ch of str) {
    const idx = B32_LOOKUP.get(ch);
    if (idx === undefined) {
      throw new TileKitError('invalid_drisl', 'DASL CID string must be lowercase RFC 4648 base32 without padding');
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (bits > 0 && (value & ((1 << bits) - 1)) !== 0) {
    throw new TileKitError('invalid_drisl', 'non-canonical trailing bits in base32 CID');
  }
  return Buffer.from(bytes);
}

class CidLink {
  constructor(raw) {
    const buf = Buffer.from(raw);
    validateCidBytes(buf);
    this.raw = buf;
    this.key = buf.toString('hex');
  }
  get codec() {
    return this.raw[1];
  }
  toString() {
    return 'b' + base32Encode(this.raw);
  }
}

function validateCidBytes(raw) {
  if (raw.length !== DASL_CID_BYTES) {
    throw new TileKitError('invalid_drisl', `CID must be ${DASL_CID_BYTES} bytes, got ${raw.length}`);
  }
  if (raw[0] !== 0x01 || (raw[1] !== CODEC_RAW && raw[1] !== CODEC_DRISL) || raw[2] !== 0x12 || raw[3] !== 0x20) {
    throw new TileKitError('invalid_drisl', 'CID is not a DASL CIDv1 (raw 0x55 or drisl 0x71, sha2-256)');
  }
}

function parseCidStr(text, expectedCodec = null) {
  if (typeof text !== 'string' || text.length !== DASL_CID_STR_LEN || !text.startsWith('b')) {
    throw new TileKitError('invalid_drisl', 'invalid DASL CID string length or multibase prefix');
  }
  const raw = base32Decode(text.slice(1));
  const link = new CidLink(raw);
  if (expectedCodec !== null && link.codec !== expectedCodec) {
    throw new TileKitError('invalid_drisl', `unexpected CID codec 0x${link.codec.toString(16)}`);
  }
  return link;
}

function computeCid(codec, data) {
  const digest = crypto.createHash('sha256').update(data).digest();
  return new CidLink(Buffer.concat([Buffer.from([0x01, codec, 0x12, 0x20]), digest]));
}

function rawCid(data) {
  return computeCid(CODEC_RAW, data);
}

function drislCid(data) {
  return computeCid(CODEC_DRISL, data);
}

// ============================================================================
// Strict DRISL (RFC 8949 core deterministic CBOR + Tag 42)
// ============================================================================

function encodeCborUint(major, n, chunks) {
  const bn = typeof n === 'bigint' ? n : BigInt(n);
  if (bn < 0n) throw new TileKitError('invalid_drisl', 'negative argument in unsigned CBOR head');
  const prefix = major << 5;
  if (bn < 24n) {
    chunks.push(Buffer.from([prefix | Number(bn)]));
  } else if (bn <= 0xffn) {
    chunks.push(Buffer.from([prefix | 24, Number(bn)]));
  } else if (bn <= 0xffffn) {
    const b = Buffer.alloc(3);
    b[0] = prefix | 25;
    b.writeUInt16BE(Number(bn), 1);
    chunks.push(b);
  } else if (bn <= 0xffffffffn) {
    const b = Buffer.alloc(5);
    b[0] = prefix | 26;
    b.writeUInt32BE(Number(bn), 1);
    chunks.push(b);
  } else if (bn <= 0xffffffffffffffffn) {
    const b = Buffer.alloc(9);
    b[0] = prefix | 27;
    b.writeBigUInt64BE(bn, 1);
    chunks.push(b);
  } else {
    throw new TileKitError('invalid_drisl', 'CBOR integer exceeds 64-bit unsigned range');
  }
}

function compareKeyBytes(a, b) {
  if (a.length !== b.length) return a.length - b.length;
  return Buffer.compare(a, b);
}

function encodeDrislItem(value, chunks, depth) {
  if (depth > MAX_DRISL_DEPTH) throw new TileKitError('invalid_drisl', 'DRISL nesting depth exceeded');
  if (value === null) {
    chunks.push(Buffer.from([0xf6]));
  } else if (typeof value === 'boolean') {
    chunks.push(Buffer.from([value ? 0xf5 : 0xf4]));
  } else if (typeof value === 'bigint') {
    if (value >= 0n) encodeCborUint(0, value, chunks);
    else encodeCborUint(1, -1n - value, chunks);
  } else if (typeof value === 'number') {
    if (Number.isInteger(value) && Number.isSafeInteger(value) && !Object.is(value, -0)) {
      if (value >= 0) encodeCborUint(0, value, chunks);
      else encodeCborUint(1, -1 - value, chunks);
    } else {
      if (!Number.isFinite(value) || Object.is(value, -0)) {
        throw new TileKitError('invalid_drisl', 'forbidden float (NaN, Inf, or -0.0) in DRISL');
      }
      const b = Buffer.alloc(9);
      b[0] = 0xfb;
      b.writeDoubleBE(value, 1);
      chunks.push(b);
    }
  } else if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    const buf = Buffer.from(value);
    encodeCborUint(2, buf.length, chunks);
    chunks.push(buf);
  } else if (typeof value === 'string') {
    const buf = Buffer.from(value, 'utf8');
    encodeCborUint(3, buf.length, chunks);
    chunks.push(buf);
  } else if (value instanceof CidLink) {
    encodeCborUint(6, 42, chunks);
    const payload = Buffer.concat([Buffer.from([0x00]), value.raw]);
    encodeCborUint(2, payload.length, chunks);
    chunks.push(payload);
  } else if (Array.isArray(value)) {
    encodeCborUint(4, value.length, chunks);
    for (const item of value) encodeDrislItem(item, chunks, depth + 1);
  } else if (typeof value === 'object') {
    const entries = Object.entries(value).map(([k, v]) => ({
      keyBytes: Buffer.from(k, 'utf8'),
      k,
      v,
    }));
    entries.sort((a, b) => compareKeyBytes(a.keyBytes, b.keyBytes));
    encodeCborUint(5, entries.length, chunks);
    for (const { keyBytes, v } of entries) {
      encodeCborUint(3, keyBytes.length, chunks);
      chunks.push(keyBytes);
      encodeDrislItem(v, chunks, depth + 1);
    }
  } else {
    throw new TileKitError('invalid_drisl', `unsupported DRISL type: ${typeof value}`);
  }
}

function encodeDrisl(value, maxBytes = DEFAULT_MAX_MANIFEST_BYTES) {
  const chunks = [];
  encodeDrislItem(value, chunks, 0);
  const out = Buffer.concat(chunks);
  if (out.length > maxBytes) {
    throw new TileKitError('package_too_large', `manifest exceeds ${maxBytes} bytes`);
  }
  return out;
}

class DrislDecoder {
  constructor(buf) {
    this.buf = buf;
    this.pos = 0;
  }
  readByte() {
    if (this.pos >= this.buf.length) throw new TileKitError('invalid_drisl', 'truncated CBOR input');
    return this.buf[this.pos++];
  }
  readExact(len) {
    const end = this.pos + len;
    if (end > this.buf.length) throw new TileKitError('invalid_drisl', 'truncated CBOR slice');
    const slice = this.buf.subarray(this.pos, end);
    this.pos = end;
    return slice;
  }
  readArg(addl) {
    if (addl < 24) return addl;
    if (addl === 24) {
      const v = this.readByte();
      if (v < 24) throw new TileKitError('invalid_drisl', 'non-minimal 1-byte CBOR integer');
      return v;
    }
    if (addl === 25) {
      const v = this.readExact(2).readUInt16BE(0);
      if (v <= 0xff) throw new TileKitError('invalid_drisl', 'non-minimal 2-byte CBOR integer');
      return v;
    }
    if (addl === 26) {
      const v = this.readExact(4).readUInt32BE(0);
      if (v <= 0xffff) throw new TileKitError('invalid_drisl', 'non-minimal 4-byte CBOR integer');
      return v;
    }
    if (addl === 27) {
      const bn = this.readExact(8).readBigUInt64BE(0);
      if (bn <= 0xffffffffn) throw new TileKitError('invalid_drisl', 'non-minimal 8-byte CBOR integer');
      return bn <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(bn) : bn;
    }
    throw new TileKitError('invalid_drisl', 'indefinite or reserved CBOR additional info');
  }
  decodeItem(depth = 0) {
    if (depth > MAX_DRISL_DEPTH) throw new TileKitError('invalid_drisl', 'CBOR nesting depth exceeded');
    const head = this.readByte();
    const major = head >> 5;
    const addl = head & 0x1f;
    if (major === 0) return this.readArg(addl);
    if (major === 1) {
      const arg = this.readArg(addl);
      return typeof arg === 'bigint' ? -1n - arg : -1 - arg;
    }
    if (major === 2) {
      const len = Number(this.readArg(addl));
      return Buffer.from(this.readExact(len));
    }
    if (major === 3) {
      const len = Number(this.readArg(addl));
      const slice = this.readExact(len);
      try {
        return new TextDecoder('utf-8', { fatal: true }).decode(slice);
      } catch {
        throw new TileKitError('invalid_drisl', 'invalid UTF-8 in CBOR text');
      }
    }
    if (major === 4) {
      const count = Number(this.readArg(addl));
      const arr = [];
      for (let i = 0; i < count; i++) arr.push(this.decodeItem(depth + 1));
      return arr;
    }
    if (major === 5) {
      const count = Number(this.readArg(addl));
      const obj = {};
      let prevKey = null;
      const td = new TextDecoder('utf-8', { fatal: true });
      for (let i = 0; i < count; i++) {
        const kh = this.readByte();
        if (kh >> 5 !== 3) throw new TileKitError('invalid_drisl', 'DRISL map keys must be text strings');
        const klen = Number(this.readArg(kh & 0x1f));
        const kbytes = this.readExact(klen);
        let kstr;
        try {
          kstr = td.decode(kbytes);
        } catch {
          throw new TileKitError('invalid_drisl', 'invalid UTF-8 map key');
        }
        if (prevKey !== null && compareKeyBytes(prevKey, kbytes) >= 0) {
          throw new TileKitError('invalid_drisl', 'DRISL map keys must be unique and sorted in deterministic order');
        }
        prevKey = kbytes;
        Object.defineProperty(obj, kstr, {
          value: this.decodeItem(depth + 1),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      return obj;
    }
    if (major === 6) {
      const tag = this.readArg(addl);
      if (tag !== 42) throw new TileKitError('invalid_drisl', `forbidden CBOR tag ${tag}; only tag 42 is allowed`);
      const bh = this.readByte();
      if (bh >> 5 !== 2) throw new TileKitError('invalid_drisl', 'CBOR tag 42 payload must be a byte string');
      const blen = Number(this.readArg(bh & 0x1f));
      if (blen !== DASL_CID_BYTES + 1) {
        throw new TileKitError('invalid_drisl', 'CBOR tag 42 CID must be 37 bytes (0x00 + 36-byte CIDv1)');
      }
      const payload = this.readExact(blen);
      if (payload[0] !== 0x00) {
        throw new TileKitError('invalid_drisl', 'CBOR tag 42 payload must start with 0x00 multibase prefix');
      }
      return new CidLink(payload.subarray(1));
    }
    if (major === 7) {
      if (addl === 20) return false;
      if (addl === 21) return true;
      if (addl === 22) return null;
      if (addl === 27) {
        const val = this.readExact(8).readDoubleBE(0);
        if (!Number.isFinite(val) || Object.is(val, -0)) {
          throw new TileKitError('invalid_drisl', 'forbidden float64 (NaN, Inf, or -0.0) in DRISL');
        }
        return val;
      }
      throw new TileKitError('invalid_drisl', 'forbidden CBOR simple value or non-float64 float in DRISL');
    }
    throw new TileKitError('invalid_drisl', `unknown CBOR major type ${major}`);
  }
}

function decodeDrisl(buf, maxBytes = DEFAULT_MAX_MANIFEST_BYTES) {
  if (!buf.length) throw new TileKitError('invalid_drisl', 'empty DRISL payload');
  if (buf.length > maxBytes) throw new TileKitError('package_too_large', `manifest exceeds ${maxBytes} bytes`);
  const dec = new DrislDecoder(buf);
  const val = dec.decodeItem(0);
  if (dec.pos !== buf.length) throw new TileKitError('invalid_drisl', 'trailing bytes after DRISL value');
  return val;
}

// ============================================================================
// CARv1 (.tile) Encoding & Decoding
// ============================================================================

function encodeUvarint(value) {
  let v = BigInt(value);
  if (v < 0n) throw new TileKitError('invalid_car', 'varint cannot be negative');
  const out = [];
  while (true) {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v !== 0n) b |= 0x80;
    out.push(b);
    if (v === 0n) break;
  }
  return Buffer.from(out);
}

function readUvarint(buf, pos) {
  let value = 0n;
  for (let i = 0; i < 9; i++) {
    if (pos >= buf.length) throw new TileKitError('invalid_car', 'truncated varint');
    const b = buf[pos++];
    if (i > 0 && b === 0) throw new TileKitError('invalid_car', 'overlong non-minimal varint');
    value |= BigInt(b & 0x7f) << BigInt(i * 7);
    if ((b & 0x80) === 0) return [Number(value), pos];
  }
  throw new TileKitError('invalid_car', 'varint exceeds 9 bytes');
}

function encodeCarV1(headerDrisl, orderedBlocks) {
  const parts = [encodeUvarint(headerDrisl.length), headerDrisl];
  const seen = new Set();
  for (const [cid, payload] of orderedBlocks) {
    if (seen.has(cid.key)) continue;
    seen.add(cid.key);
    parts.push(encodeUvarint(DASL_CID_BYTES + payload.length), cid.raw, payload);
  }
  return Buffer.concat(parts);
}

function parseCarV1(
  buf,
  maxTotalBytes = DEFAULT_MAX_TOTAL_BYTES,
  maxAssetBytes = DEFAULT_MAX_ASSET_BYTES,
  maxManifestBytes = DEFAULT_MAX_MANIFEST_BYTES,
  maxBlocks = DEFAULT_MAX_RESOURCE_COUNT * 2
) {
  if (!buf.length) throw new TileKitError('invalid_car', 'empty .tile file');
  let [headerLen, pos] = readUvarint(buf, 0);
  if (headerLen === 0) throw new TileKitError('invalid_car', 'zero-length CAR header');
  if (headerLen > maxManifestBytes) throw new TileKitError('package_too_large', `CAR header exceeds ${maxManifestBytes} bytes`);
  if (pos + headerLen > buf.length) throw new TileKitError('invalid_car', 'truncated CAR header');
  const headerBytes = buf.subarray(pos, pos + headerLen);
  pos += headerLen;

  const headerObj = decodeDrisl(headerBytes, maxManifestBytes);
  if (!headerObj || typeof headerObj !== 'object' || Array.isArray(headerObj) || headerObj instanceof CidLink) {
    throw new TileKitError('invalid_car', 'CAR header must be a DRISL map');
  }
  if (!Number.isInteger(headerObj.version) || headerObj.version !== 1) throw new TileKitError('invalid_car', 'CAR header must declare integer version == 1');
  if (!Array.isArray(headerObj.roots)) throw new TileKitError('invalid_car', 'CAR header must declare a roots array');

  let rootManifestCid = null;
  if (headerObj.roots.length === 0) {
    rootManifestCid = null;
  } else if (headerObj.roots.length === 1 && headerObj.roots[0] instanceof CidLink) {
    if (headerObj.roots[0].codec !== CODEC_DRISL) {
      throw new TileKitError('invalid_car', 'CAR root manifest CID must use DRISL codec 0x71');
    }
    rootManifestCid = headerObj.roots[0];
  } else {
    throw new TileKitError('invalid_car', 'CAR roots must contain 0 or 1 DRISL CID');
  }

  const seenCids = new Set();
  const rawBlocks = new Map();
  let rootBlockBytes = null;
  let runningRawTotal = 0;

  while (pos < buf.length) {
    if (seenCids.size >= maxBlocks) {
      throw new TileKitError('too_many_resources', `CAR block count exceeds cap of ${maxBlocks}`);
    }
    const [secLen, nextPos] = readUvarint(buf, pos);
    pos = nextPos;
    if (secLen < DASL_CID_BYTES) throw new TileKitError('invalid_car', 'CAR block shorter than 36-byte DASL CID');
    const dataLen = secLen - DASL_CID_BYTES;
    if (dataLen > maxAssetBytes) throw new TileKitError('asset_too_large', `resource exceeds ${maxAssetBytes} bytes`);
    if (pos + secLen > buf.length) throw new TileKitError('invalid_car', 'truncated CAR block');
    const cidSlice = buf.subarray(pos, pos + DASL_CID_BYTES);
    const payload = Buffer.from(buf.subarray(pos + DASL_CID_BYTES, pos + secLen));
    pos += secLen;

    const declaredCid = new CidLink(cidSlice);
    if (seenCids.has(declaredCid.key)) throw new TileKitError('invalid_car', 'duplicate block CID in CAR file');
    seenCids.add(declaredCid.key);

    if (declaredCid.codec === CODEC_RAW) {
      runningRawTotal += dataLen;
      if (runningRawTotal > maxTotalBytes) {
        throw new TileKitError('package_too_large', `total unique resource bytes exceed ${maxTotalBytes}`);
      }
      if (rawCid(payload).key !== declaredCid.key) {
        throw new TileKitError('cid_mismatch', `block checksum mismatch for ${declaredCid.toString()}`);
      }
      rawBlocks.set(declaredCid.key, { cid: declaredCid, data: payload });
    } else {
      if (!rootManifestCid || rootManifestCid.key !== declaredCid.key) {
        throw new TileKitError('unreferenced_block', 'unexpected DRISL block in CAR file');
      }
      if (dataLen > maxManifestBytes) {
        throw new TileKitError('package_too_large', `manifest block exceeds ${maxManifestBytes} bytes`);
      }
      if (drislCid(payload).key !== declaredCid.key) {
        throw new TileKitError('manifest_cid_mismatch', 'manifest block checksum mismatch');
      }
      rootBlockBytes = payload;
    }
  }

  if (rootManifestCid === null) {
    return {
      manifestCid: drislCid(headerBytes),
      manifestBytes: Buffer.from(headerBytes),
      manifest: headerObj,
      inlineHeader: true,
      rawBlocks,
    };
  }
  if (!rootBlockBytes) throw new TileKitError('invalid_car', 'CAR header references a missing root manifest block');
  const manifestObj = decodeDrisl(rootBlockBytes, maxManifestBytes);
  if (!manifestObj || typeof manifestObj !== 'object' || Array.isArray(manifestObj) || manifestObj instanceof CidLink) {
    throw new TileKitError('invalid_drisl', 'manifest must be a DRISL map');
  }
  return {
    manifestCid: rootManifestCid,
    manifestBytes: rootBlockBytes,
    manifest: manifestObj,
    inlineHeader: false,
    rawBlocks,
  };
}

// ============================================================================
// Raster Image Inspection & Pure-Stdlib PNG Generator
// ============================================================================

function inspectRasterImage(data) {
  if (data.length >= 24 && data.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) && data.subarray(12, 16).toString('ascii') === 'IHDR') {
    const w = data.readUInt32BE(16);
    const h = data.readUInt32BE(20);
    if (w > 0 && h > 0) return { mime: 'image/png', width: w, height: h };
  }
  if (data.length >= 12 && data.subarray(0, 4).toString('ascii') === 'RIFF' && data.subarray(8, 12).toString('ascii') === 'WEBP') {
    const chunk = data.subarray(12, 16).toString('ascii');
    if (data.length >= 30 && chunk === 'VP8X') {
      const w = 1 + (data[24] | (data[25] << 8) | (data[26] << 16));
      const h = 1 + (data[27] | (data[28] << 8) | (data[29] << 16));
      return { mime: 'image/webp', width: w, height: h };
    }
    if (data.length >= 30 && chunk === 'VP8 ' && data[23] === 0x9d && data[24] === 0x01 && data[25] === 0x2a) {
      return { mime: 'image/webp', width: data.readUInt16LE(26) & 0x3fff, height: data.readUInt16LE(28) & 0x3fff };
    }
    if (data.length >= 25 && chunk === 'VP8L' && data[20] === 0x2f) {
      const bits = data.readUInt32LE(21);
      return { mime: 'image/webp', width: (bits & 0x3fff) + 1, height: ((bits >>> 14) & 0x3fff) + 1 };
    }
  }
  if (data.length >= 4 && data[0] === 0xff && data[1] === 0xd8) {
    let i = 2;
    while (i + 4 < data.length) {
      if (data[i] !== 0xff) {
        i++;
        continue;
      }
      while (i < data.length && data[i] === 0xff) i++;
      if (i >= data.length) break;
      const marker = data[i++];
      if (marker === 0xd8 || marker === 0xd9 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
      if (i + 2 > data.length) break;
      const segLen = data.readUInt16BE(i);
      if (segLen < 2 || i + segLen > data.length) break;
      if ([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf].includes(marker)) {
        if (i + 7 <= data.length) {
          const h = data.readUInt16BE(i + 3);
          const w = data.readUInt16BE(i + 5);
          if (w > 0 && h > 0) return { mime: 'image/jpeg', width: w, height: h };
        }
        break;
      }
      i += segLen;
    }
  }
  return null;
}

const FONT_5X7 = {
  A: ['01110', '10001', '10001', '11111', '10001', '10001', '10001'],
  B: ['11110', '10001', '10001', '11110', '10001', '10001', '11110'],
  C: ['01110', '10001', '10000', '10000', '10000', '10001', '01110'],
  D: ['11110', '10001', '10001', '10001', '10001', '10001', '11110'],
  E: ['11111', '10000', '10000', '11110', '10000', '10000', '11111'],
  F: ['11111', '10000', '10000', '11110', '10000', '10000', '10000'],
  G: ['01110', '10001', '10000', '10111', '10001', '10001', '01110'],
  H: ['10001', '10001', '10001', '11111', '10001', '10001', '10001'],
  I: ['01110', '00100', '00100', '00100', '00100', '00100', '01110'],
  J: ['00111', '00010', '00010', '00010', '10010', '10010', '01100'],
  K: ['10001', '10010', '10100', '11000', '10100', '10010', '10001'],
  L: ['10000', '10000', '10000', '10000', '10000', '10000', '11111'],
  M: ['10001', '11011', '10101', '10101', '10001', '10001', '10001'],
  N: ['10001', '11001', '10101', '10011', '10001', '10001', '10001'],
  O: ['01110', '10001', '10001', '10001', '10001', '10001', '01110'],
  P: ['11110', '10001', '10001', '11110', '10000', '10000', '10000'],
  Q: ['01110', '10001', '10001', '10001', '10101', '10010', '01101'],
  R: ['11110', '10001', '10001', '11110', '10100', '10010', '10001'],
  S: ['01111', '10000', '10000', '01110', '00001', '00001', '11110'],
  T: ['11111', '00100', '00100', '00100', '00100', '00100', '00100'],
  U: ['10001', '10001', '10001', '10001', '10001', '10001', '01110'],
  V: ['10001', '10001', '10001', '10001', '10001', '01010', '00100'],
  W: ['10001', '10001', '10001', '10101', '10101', '11011', '10001'],
  X: ['10001', '10001', '01010', '00100', '01010', '10001', '10001'],
  Y: ['10001', '10001', '01010', '00100', '00100', '00100', '00100'],
  Z: ['11111', '00001', '00010', '00100', '01000', '10000', '11111'],
  0: ['01110', '10001', '10011', '10101', '11001', '10001', '01110'],
  1: ['00100', '01100', '00100', '00100', '00100', '00100', '01110'],
  2: ['01110', '10001', '00001', '00110', '01000', '10000', '11111'],
  3: ['11110', '00001', '00001', '01110', '00001', '00001', '11110'],
  4: ['00010', '00110', '01010', '10010', '11111', '00010', '00010'],
  5: ['11111', '10000', '11110', '00001', '00001', '10001', '01110'],
  6: ['01110', '10000', '11110', '10001', '10001', '10001', '01110'],
  7: ['11111', '00001', '00010', '00100', '01000', '01000', '01000'],
  8: ['01110', '10001', '10001', '01110', '10001', '10001', '01110'],
  9: ['01110', '10001', '10001', '01111', '00001', '00001', '01110'],
  '-': ['00000', '00000', '00000', '11111', '00000', '00000', '00000'],
  '+': ['00000', '00100', '00100', '11111', '00100', '00100', '00000'],
  '?': ['01110', '10001', '00001', '00110', '00100', '00000', '00100'],
};

const CRC32_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(tagStr, payload) {
  const tag = Buffer.from(tagStr, 'ascii');
  const len = Buffer.alloc(4);
  len.writeUInt32BE(payload.length, 0);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([tag, payload])), 0);
  return Buffer.concat([len, tag, payload, crc]);
}

function parseHexRgb(color) {
  const c = color.trim();
  if (!HEX_COLOR_RE.test(c)) throw new TileKitError('invalid_color', `invalid hex color '${color}' (expected #RGB or #RRGGBB)`);
  let h = c.slice(1);
  if (h.length === 3) h = h[0] + h[0] + h[1] + h[1] + h[2] + h[2];
  return [parseInt(h.slice(0, 2), 16), parseInt(h.slice(2, 4), 16), parseInt(h.slice(4, 6), 16)];
}

function renderIconPng(size = 128, bgHex = '#1D4ED8', fgHex = '#FFFFFF', text = null, shape = 'grid') {
  if (size < 32 || size > 1024) throw new TileKitError('invalid_icon', 'icon size must be between 32 and 1024 pixels');
  const [br, bgC, bb] = parseHexRgb(bgHex);
  const [fr, fgC, fb] = parseHexRgb(fgHex);
  const radius = size * 0.22;
  const br2 = Math.max(0, Math.trunc(br * 0.82));
  const bg2 = Math.max(0, Math.trunc(bgC * 0.82));
  const bb2 = Math.max(0, Math.trunc(bb * 0.82));

  const buf = Buffer.alloc(size * size * 4);
  const setPx = (x, y, r, g, b, a) => {
    if (x >= 0 && x < size && y >= 0 && y < size) {
      const idx = (y * size + x) * 4;
      buf[idx] = r;
      buf[idx + 1] = g;
      buf[idx + 2] = b;
      buf[idx + 3] = a;
    }
  };

  for (let y = 0; y < size; y++) {
    const t = y / Math.max(1, size - 1);
    const cr = Math.trunc(br + (br2 - br) * t);
    const cg = Math.trunc(bgC + (bg2 - bgC) * t);
    const cb = Math.trunc(bb + (bb2 - bb) * t);
    for (let x = 0; x < size; x++) {
      const cx = Math.min(Math.max(x + 0.5, radius), size - radius);
      const cy = Math.min(Math.max(y + 0.5, radius), size - radius);
      const dist = Math.hypot(x + 0.5 - cx, y + 0.5 - cy);
      let alpha = 0;
      if (dist <= radius - 0.5) alpha = 255;
      else if (dist < radius + 0.5) alpha = Math.trunc(Math.max(0, Math.min(1, radius + 0.5 - dist)) * 255);
      if (alpha) setPx(x, y, cr, cg, cb, alpha);
    }
  }

  const cleanText = (text || '').trim().toUpperCase().slice(0, 3);
  if (cleanText) {
    const glyphs = [...cleanText].map((ch) => FONT_5X7[ch] || FONT_5X7['?']);
    const cols = glyphs.length * 5 + (glyphs.length - 1);
    const rows = 7;
    const scale = Math.max(1, Math.trunc(Math.min((size * 0.62) / cols, (size * 0.56) / rows)));
    const ox = Math.trunc((size - cols * scale) / 2);
    const oy = Math.trunc((size - rows * scale) / 2);
    glyphs.forEach((glyph, gi) => {
      const gx = ox + gi * 6 * scale;
      glyph.forEach((rowBits, rI) => {
        for (let cI = 0; cI < rowBits.length; cI++) {
          if (rowBits[cI] === '1') {
            for (let dy = 0; dy < scale; dy++) {
              for (let dx = 0; dx < scale; dx++) {
                setPx(gx + cI * scale + dx, oy + rI * scale + dy, fr, fgC, fb, 255);
              }
            }
          }
        }
      });
    });
  } else if (shape === 'circle') {
    const rOuter = size * 0.28;
    const mid = size / 2;
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        const d = Math.hypot(x + 0.5 - mid, y + 0.5 - mid);
        if (d <= rOuter - 0.5) {
          setPx(x, y, fr, fgC, fb, 255);
        } else if (d < rOuter + 0.5) {
          const k = Math.max(0, Math.min(1, rOuter + 0.5 - d));
          const idx = (y * size + x) * 4;
          buf[idx] = Math.trunc(fr * k + buf[idx] * (1 - k));
          buf[idx + 1] = Math.trunc(fgC * k + buf[idx + 1] * (1 - k));
          buf[idx + 2] = Math.trunc(fb * k + buf[idx + 2] * (1 - k));
        }
      }
    }
  } else {
    const pad = Math.trunc(size * 0.22);
    const gap = Math.max(2, Math.trunc(size * 0.08));
    const cell = Math.trunc((size - 2 * pad - gap) / 2);
    const coords = [
      [pad, pad, 255],
      [pad + cell + gap, pad, 200],
      [pad, pad + cell + gap, 200],
      [pad + cell + gap, pad + cell + gap, 255],
    ];
    for (const [bx, by, a] of coords) {
      for (let y = by; y < by + cell; y++) {
        for (let x = bx; x < bx + cell; x++) {
          const idx = (y * size + x) * 4;
          const k = a / 255;
          buf[idx] = Math.trunc(fr * k + buf[idx] * (1 - k));
          buf[idx + 1] = Math.trunc(fgC * k + buf[idx + 1] * (1 - k));
          buf[idx + 2] = Math.trunc(fb * k + buf[idx + 2] * (1 - k));
        }
      }
    }
  }

  const stride = size * 4;
  const rawRows = Buffer.alloc(size * (stride + 1));
  for (let y = 0; y < size; y++) {
    rawRows[y * (stride + 1)] = 0;
    buf.copy(rawRows, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const compressed = zlib.deflateSync(rawRows, { level: 9 });
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', compressed),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

// ============================================================================
// Path, Header & Directory Loading
// ============================================================================

function guessContentType(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  return MIME_MAP[ext] || 'application/octet-stream';
}

function mediaTypeEssence(ct) {
  return String(ct || '').split(';', 1)[0].trim().toLowerCase();
}

function validateResourcePath(rpath, locked = false) {
  const encoded = Buffer.from(rpath, 'utf8');
  if (!rpath || encoded.length > MAX_PATH_BYTES || !rpath.startsWith('/')) {
    return ['invalid_path', `resource path '${rpath}' must start with '/' and be 1..=${MAX_PATH_BYTES} bytes`];
  }
  if (locked) {
    if (!LOCKED_PATH_RE.test(rpath)) {
      return ['invalid_path', `resource path '${rpath}' may use only ASCII [A-Za-z0-9/._~-] in locked profile`];
    }
  } else {
    for (const b of encoded) {
      if (b <= 0x1f || b === 0x7f || b === 0x5c || b === 0x3f || b === 0x23) {
        return ['invalid_path', `resource path '${rpath}' contains forbidden characters`];
      }
    }
  }
  if (rpath.length > 1 && rpath.endsWith('/')) {
    return ['invalid_path', `non-root resource path '${rpath}' must not end with '/'`];
  }
  if (rpath.includes('//')) {
    return ['invalid_path', `resource path '${rpath}' must not contain '//'`];
  }
  for (const seg of rpath.slice(1).split('/')) {
    if (seg === '.' || seg === '..') {
      return ['invalid_path', `resource path '${rpath}' must not contain '.' or '..' segments`];
    }
  }
  const lower = rpath.toLowerCase();
  if (lower === RESERVED_PREFIX_LOWER || lower.startsWith(RESERVED_PREFIX_LOWER + '/')) {
    return ['reserved_path', `path '${rpath}' falls under reserved host prefix '${RESERVED_PREFIX_LOWER}/'`];
  }
  return null;
}

function cspHasReporting(csp) {
  for (const policy of csp.split(',')) {
    for (const directive of policy.split(';')) {
      const tok = directive.trim().split(/\s+/)[0]?.toLowerCase();
      if (tok === 'report-uri' || tok === 'report-to') return true;
    }
  }
  return false;
}

function countFilesInDir(dirPath) {
  let n = 0;
  for (const ent of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const full = path.join(dirPath, ent.name);
    if (ent.isDirectory()) n += countFilesInDir(full);
    else if (ent.isFile()) n++;
  }
  return n;
}

function loadTileDirectory(dirPath, { excludePath = null, allowGit = true } = {}) {
  const root = path.resolve(dirPath);
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) {
    throw new TileKitError('missing_directory', `tile directory does not exist: ${dirPath}`);
  }
  const hasGit = fs.existsSync(path.join(root, '.git'));
  if (hasGit && !allowGit) {
    throw new TileKitError('git_directory', `'${dirPath}' contains a .git directory; pass a clean tile directory or use --force`);
  }
  const manifestFile = path.join(root, 'manifest.json');
  if (!fs.existsSync(manifestFile)) {
    throw new TileKitError('missing_manifest', 'manifest.json is required at the tile root');
  }
  const mfLst = fs.lstatSync(manifestFile);
  if (mfLst.isSymbolicLink()) {
    throw new TileKitError('invalid_manifest', 'manifest.json must not be a symbolic link');
  }
  if (!mfLst.isFile() || mfLst.size > DEFAULT_MAX_MANIFEST_BYTES * 2) {
    throw new TileKitError('invalid_manifest', 'manifest.json is not a regular readable file');
  }
  let manifest;
  try {
    manifest = JSON.parse(fs.readFileSync(manifestFile, 'utf8'));
  } catch (err) {
    throw new TileKitError('invalid_manifest', `failed to parse manifest.json: ${err.message}`);
  }
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    throw new TileKitError('invalid_manifest', 'manifest.json must be a JSON object');
  }
  if (manifest.resources !== undefined && (!manifest.resources || typeof manifest.resources !== 'object' || Array.isArray(manifest.resources))) {
    throw new TileKitError('invalid_manifest', "manifest.json 'resources' must be an object when present");
  }
  const declaredMap = manifest.resources || {};
  const excludedReal = excludePath ? path.resolve(excludePath) : null;
  const leftOut = [];
  const files = [];

  function walk(cur) {
    const entries = fs.readdirSync(cur, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const ent of entries) {
      const full = path.join(cur, ent.name);
      const relPosix = path.relative(root, full).split(path.sep).join('/');
      if (ent.isSymbolicLink()) {
        leftOut.push({ file: relPosix, why: 'symbolic link' });
        continue;
      }
      if (ent.isDirectory()) {
        if (ent.name.startsWith('.') || ent.name === 'node_modules') {
          const prefix = '/' + relPosix + '/';
          if (Object.keys(declaredMap).some((k) => k.startsWith(prefix))) {
            walk(full);
          } else {
            const count = countFilesInDir(full);
            leftOut.push({ file: relPosix + '/', why: `ignored directory (${count} file${count === 1 ? '' : 's'})` });
          }
          continue;
        }
        walk(full);
        continue;
      }
      if (!ent.isFile()) continue;
      if (relPosix === 'manifest.json' || ent.name === '.DS_Store') continue;
      if (excludedReal && path.resolve(full) === excludedReal) {
        leftOut.push({ file: relPosix, why: 'output file' });
        continue;
      }
      const resPath = relPosix === 'index.html' ? '/' : '/' + relPosix;
      const explicitlyNamed = Object.hasOwn(declaredMap, resPath);
      if (ent.name.startsWith('.') && !explicitlyNamed) {
        leftOut.push({ file: relPosix, why: 'dot-file' });
        continue;
      }
      if (ent.name.toLowerCase().endsWith('.tile') && !explicitlyNamed) {
        leftOut.push({ file: relPosix, why: '.tile archive' });
        continue;
      }
      const data = fs.readFileSync(full);
      const rawEntry = declaredMap[resPath] || {};
      const headers = {};
      let ct = null;
      if (rawEntry && typeof rawEntry === 'object') {
        for (const [k, v] of Object.entries(rawEntry)) {
          if (k === 'src') continue;
          if (typeof v === 'string') {
            if (k === 'content-type') ct = v;
            else headers[k] = v;
          }
        }
      }
      if (!ct) ct = guessContentType(full);
      files.push({ resourcePath: resPath, relFile: relPosix, absPath: full, data, contentType: ct, headers });
    }
  }
  walk(root);
  return { root, manifest, files, leftOut, hasGit };
}

// ============================================================================
// Validation Engine
// ============================================================================

const REMOTE_SUBRESOURCE_HTML_RE = /<(?:script|img|iframe|source|audio|video|embed)\b[^>]*?\b(?:src|srcset)\s*=\s*['"]?\s*(?:https?:)?\/\//i;
const REMOTE_LINK_HTML_RE = /<link\b(?![^>]*\brel\s*=\s*['"]?canonical\b)[^>]*?\bhref\s*=\s*['"]?\s*(?:https?:)?\/\//i;
const PRECONNECT_HTML_RE = /<link\b[^>]*\brel\s*=\s*['"]?\s*(?:preconnect|dns-prefetch|manifest)\b/i;
const FORBIDDEN_TAG_HTML_RE = /<(?:object|embed)\b/i;
const REMOTE_BASE_HTML_RE = /<base\b[^>]*\bhref\s*=\s*['"]?\s*(?:https?:)?\/\//i;
const REMOTE_CSS_URL_RE = /(?:@import\s+|url\(\s*)['"]?\s*(?:https?:)?\/\//i;
const REMOTE_FETCH_JS_RE = /\bfetch\s*\(\s*['"`](?:https?:)?\/\//;
const NETWORK_API_JS_RE = /\b(?:new\s+(?:WebSocket|EventSource|RTCPeerConnection|WebTransport)\b|navigator\.sendBeacon\s*\()/;
const SW_REG_JS_RE = /navigator\.serviceWorker\.register\s*\(/;
const SHARED_WORKER_JS_RE = /\bnew\s+SharedWorker\s*\(/;
const BLOB_WORKER_JS_RE = /\bnew\s+Worker\s*\(\s*['"`](?:blob:|data:)/;
const ANY_WORKER_JS_RE = /\bnew\s+(?:Worker|SharedWorker)\s*\(/;
const SYNC_XHR_JS_RE = /\.open\s*\([^)]*,\s*false\s*\)/;
const STORAGE_JS_RE = /\b(?:localStorage|sessionStorage|indexedDB|caches\.(?:open|match|keys)|document\.cookie)\b/;
const WINDOW_OPEN_RE = /\bwindow\.open\s*\(/;
const TARGET_BLANK_RE = /\btarget\s*=\s*['"]?_blank['"]?/i;
const INTERNAL_HTML_REF_RE = /<(script|link|img|source|audio|video|iframe|a)\b[^>]*?\b(?:src|href)\s*=\s*['"]([^'"<>]+)['"]/gi;
const INTERNAL_JS_QUERY_RE = /\bfetch\s*\(\s*['"](\/[^'"?\s]+\?[^'"]*)['"]/;
const HEAD_CHARSET_RE = /<meta\b[^>]*charset\s*=/i;
const TITLE_TAG_RE = /<title\b[^>]*>[^<]+<\/title>/i;
const ROOT_VH_CSS_RE = /(?:^|[}\s,])(?:html|body)\s*\{[^}]*height\s*:\s*100(?:vh|%)/i;

function stripJsComments(text) {
  return text.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|[^:])\/\/[^\n]*/g, '$1');
}

function buildCarHeaderObj(loaded, allowedHeaders) {
  const header = {};
  for (const [k, v] of Object.entries(loaded.manifest)) {
    if (k === 'resources' || k === 'version' || k === 'roots') continue;
    if (k === 'prev') {
      const pstr = v && typeof v === 'object' && Object.keys(v).length === 1 && typeof v.$link === 'string' ? v.$link : v;
      if (typeof pstr === 'string') header.prev = parseCidStr(pstr, CODEC_DRISL);
      continue;
    }
    header[k] = v;
  }
  const resMap = {};
  for (const lf of loaded.files) {
    const entry = { src: rawCid(lf.data), 'content-type': lf.contentType };
    for (const [hk, hv] of Object.entries(lf.headers)) {
      if (hk === 'content-encoding') continue;
      if (allowedHeaders.has(hk)) entry[hk] = hv;
    }
    resMap[lf.resourcePath] = entry;
  }
  header.resources = resMap;
  header.version = 1;
  header.roots = [];
  return header;
}

function validateTileDir(
  dirPath,
  { profile = 'dasl', rulesPath = null, maxTotalBytes = null, maxAssetBytes = null, maxResources = null, excludePath = null } = {}
) {
  const errors = [];
  const warnings = [];
  const addIssue = (bucket, code, message, rpath = null) => {
    const item = { code, message };
    if (rpath) item.path = rpath;
    bucket.push(item);
  };

  let customRules = {};
  if (rulesPath) {
    try {
      customRules = JSON.parse(fs.readFileSync(rulesPath, 'utf8'));
    } catch (err) {
      throw new TileKitError('invalid_rules', `failed to load rules file '${rulesPath}': ${err.message}`);
    }
    if (!customRules || typeof customRules !== 'object' || Array.isArray(customRules)) {
      throw new TileKitError('invalid_rules', 'rules file must be a JSON object');
    }
    if (customRules.profile && profile === 'dasl') profile = String(customRules.profile);
  }
  if (profile !== 'dasl' && profile !== 'locked') {
    throw new TileKitError('invalid_profile', `unknown profile '${profile}' (expected 'dasl' or 'locked')`);
  }

  const limits = customRules.limits && typeof customRules.limits === 'object' ? customRules.limits : {};
  const defaultResources = profile === 'locked' ? LOCKED_MAX_RESOURCE_COUNT : DEFAULT_MAX_RESOURCE_COUNT;
  const defaultAsset = profile === 'locked' ? LOCKED_MAX_ASSET_BYTES : DEFAULT_MAX_ASSET_BYTES;
  const defaultTotal = profile === 'locked' ? LOCKED_MAX_TOTAL_BYTES : DEFAULT_MAX_TOTAL_BYTES;
  const limResources = maxResources ?? Number(limits.max_resources ?? defaultResources);
  const limAsset = maxAssetBytes ?? Number(limits.max_asset_bytes ?? defaultAsset);
  const limTotal = maxTotalBytes ?? Number(limits.max_total_bytes ?? defaultTotal);
  const limManifest = Number(limits.max_manifest_bytes ?? DEFAULT_MAX_MANIFEST_BYTES);
  const limIconBytes = Number(limits.max_icon_bytes ?? DEFAULT_MAX_ICON_BYTES);
  const limIconDim = Number(limits.max_icon_dim ?? DEFAULT_MAX_ICON_DIM);

  const allowedHeaders = Array.isArray(customRules.allowed_headers)
    ? new Set(customRules.allowed_headers)
    : profile === 'locked'
      ? LOCKED_ALLOWED_HEADERS
      : DASL_ALLOWED_HEADERS;

  let loaded;
  try {
    loaded = loadTileDirectory(dirPath, { excludePath, allowGit: true });
  } catch (err) {
    if (err instanceof TileKitError) {
      addIssue(errors, err.code, err.message, err.resourcePath);
      return { ok: false, profile, errors, warnings, left_out: [], stats: {} };
    }
    throw err;
  }

  const manifest = loaded.manifest;
  if (loaded.hasGit) addIssue(warnings, 'git_directory', 'source directory contains .git; bundle from a clean output directory');

  const name = manifest.name;
  if (typeof name !== 'string' || !name.trim()) {
    addIssue(errors, 'missing_name', "manifest.json must include a non-empty 'name' string", 'manifest.json');
  } else {
    const tname = name.trim();
    if ([...tname].length > 100 || Buffer.byteLength(tname, 'utf8') > 1000) {
      addIssue(errors, 'invalid_name', "manifest 'name' exceeds 100 characters / 1000 bytes", 'manifest.json');
    }
    if (/[\x00-\x1f\x7f]/.test(tname)) {
      addIssue(errors, 'invalid_name', "manifest 'name' contains control characters", 'manifest.json');
    }
  }

  if ('short_name' in manifest) {
    const sn = manifest.short_name;
    if (typeof sn !== 'string' || !sn.trim() || [...sn.trim()].length > 40 || Buffer.byteLength(sn.trim(), 'utf8') > 400) {
      addIssue(errors, 'invalid_short_name', "manifest 'short_name' must be a non-empty string <= 40 chars", 'manifest.json');
    }
  }

  const desc = manifest.description;
  if (desc === undefined || desc === null || (typeof desc === 'string' && !desc.trim())) {
    addIssue(customRules.require_description ? errors : warnings, 'missing_description', "manifest.json has no 'description' (recommended for cards and indexes)", 'manifest.json');
  } else if (typeof desc !== 'string' || [...desc.trim()].length > 300 || Buffer.byteLength(desc.trim(), 'utf8') > 3000) {
    addIssue(errors, 'invalid_description', "manifest 'description' must be a string <= 300 characters", 'manifest.json');
  }

  for (const ck of ['theme_color', 'background_color']) {
    if (ck in manifest) {
      const cv = manifest[ck];
      if (typeof cv !== 'string' || !cv.trim()) {
        addIssue(errors, 'invalid_color', `manifest '${ck}' must be a non-empty string`, 'manifest.json');
      } else if (!HEX_COLOR_RE.test(cv.trim())) {
        addIssue(profile === 'locked' ? errors : warnings, 'invalid_color', `manifest '${ck}' should be #RGB or #RRGGBB (got '${cv}')`, 'manifest.json');
      }
    }
  }

  let fitMode = 'none';
  if (manifest.sizing !== undefined) {
    const s = manifest.sizing;
    if (!s || typeof s !== 'object' || Array.isArray(s)) {
      addIssue(errors, 'invalid_sizing', "manifest 'sizing' must be an object", 'manifest.json');
    } else {
      for (const dk of ['width', 'height', 'minWidth', 'minHeight', 'maxWidth', 'maxHeight']) {
        if (dk in s) {
          const dv = s[dk];
          if (!Number.isInteger(dv) || dv < 1 || dv > 8192) {
            addIssue(errors, 'invalid_sizing', `sizing.${dk} must be an integer in 1..=8192`, 'manifest.json');
          }
        }
      }
      if (Number.isInteger(s.minWidth) && Number.isInteger(s.maxWidth) && s.minWidth > s.maxWidth) {
        addIssue(warnings, 'invalid_sizing', 'sizing.minWidth exceeds sizing.maxWidth', 'manifest.json');
      }
      if (Number.isInteger(s.minHeight) && Number.isInteger(s.maxHeight) && s.minHeight > s.maxHeight) {
        addIssue(warnings, 'invalid_sizing', 'sizing.minHeight exceeds sizing.maxHeight', 'manifest.json');
      }
      if ('fit' in s) {
        if (!SIZING_FIT_VALUES.has(s.fit)) {
          addIssue(errors, 'invalid_sizing', `sizing.fit must be one of ${[...SIZING_FIT_VALUES].sort().join(', ')}`, 'manifest.json');
        } else {
          fitMode = s.fit;
        }
      }
    }
  }

  if ('categories' in manifest) {
    if (!Array.isArray(manifest.categories) || !manifest.categories.every((c) => typeof c === 'string' && c.trim())) {
      addIssue(errors, 'invalid_categories', "manifest 'categories' must be an array of non-empty strings", 'manifest.json');
    }
  }

  if ('prev' in manifest) {
    const prev = manifest.prev;
    const pstr = prev && typeof prev === 'object' && Object.keys(prev).length === 1 ? prev.$link : prev;
    if (typeof pstr !== 'string') {
      addIssue(errors, 'invalid_prev', "manifest 'prev' must be a DRISL CID string or {'$link': '<cid>'}", 'manifest.json');
    } else {
      try {
        parseCidStr(pstr, CODEC_DRISL);
      } catch (err) {
        addIssue(errors, 'invalid_prev', `invalid manifest 'prev' CID: ${err.message}`, 'manifest.json');
      }
    }
  }

  const byPath = new Map();
  const uniqueCids = new Map();
  const strictPaths = profile === 'locked';
  for (const lf of loaded.files) {
    const perr = validateResourcePath(lf.resourcePath, strictPaths);
    if (perr) {
      addIssue(errors, perr[0], perr[1], lf.resourcePath);
      continue;
    }
    if (byPath.has(lf.resourcePath)) {
      addIssue(errors, 'duplicate_path', `duplicate resource path '${lf.resourcePath}'`, lf.resourcePath);
      continue;
    }
    byPath.set(lf.resourcePath, lf);
    const cid = rawCid(lf.data);
    if (!uniqueCids.has(cid.key)) uniqueCids.set(cid.key, lf.data.length);
    if (lf.data.length > limAsset) {
      addIssue(errors, 'asset_too_large', `resource exceeds ${limAsset} bytes (${lf.data.length} B)`, lf.resourcePath);
    }
  }

  const declaredRes = manifest.resources && typeof manifest.resources === 'object' ? manifest.resources : {};
  for (const [resKey, resVal] of Object.entries(declaredRes)) {
    const perr = validateResourcePath(resKey, strictPaths);
    if (perr) {
      addIssue(errors, perr[0], perr[1], resKey);
      continue;
    }
    if (!byPath.has(resKey)) {
      addIssue(errors, 'missing_resource', `manifest.json declares resource '${resKey}' with no matching file`, resKey);
    }
    if (!resVal || typeof resVal !== 'object' || Array.isArray(resVal)) {
      addIssue(errors, 'invalid_manifest', `manifest resources['${resKey}'] must be an object`, resKey);
      continue;
    }
    for (const [hk, hv] of Object.entries(resVal)) {
      if (hk === 'src') continue;
      if (hk !== hk.toLowerCase()) {
        addIssue(errors, 'unsupported_header', `header '${hk}' on '${resKey}' must be lowercase`, resKey);
        continue;
      }
      if (hk === 'content-encoding') {
        addIssue(warnings, 'ignored_header', `MASL ignores 'content-encoding' on '${resKey}'`, resKey);
        continue;
      }
      if (!allowedHeaders.has(hk)) {
        addIssue(errors, 'unsupported_header', `unsupported header '${hk}' on '${resKey}' for profile '${profile}'`, resKey);
        continue;
      }
      if (typeof hv !== 'string' || !hv || Buffer.byteLength(hv, 'utf8') > MAX_HEADER_VALUE_BYTES || /[\r\n\x00]/.test(hv)) {
        addIssue(errors, 'unsupported_header', `invalid header value for '${hk}' on '${resKey}'`, resKey);
        continue;
      }
      if (hk === 'content-security-policy' && cspHasReporting(hv)) {
        addIssue(errors, 'unsupported_header', 'content-security-policy must not contain report-uri or report-to', resKey);
      }
      if (hk === 'sourcemap' && !byPath.has(hv.trim())) {
        addIssue(errors, 'invalid_sourcemap', `sourcemap header '${hv}' does not point to a resource in this tile`, resKey);
      }
      if (hk === 'speculation-rules') {
        addIssue(warnings, 'ignored_header', "hosts drop 'speculation-rules' headers on tile resources", resKey);
      }
    }
  }

  if (byPath.size > limResources) {
    addIssue(errors, 'too_many_resources', `tile has ${byPath.size} resources (limit ${limResources})`);
  }
  let totalBytes = 0;
  for (const lf of byPath.values()) totalBytes += lf.data.length;
  let totalUniqueBytes = 0;
  for (const sz of uniqueCids.values()) totalUniqueBytes += sz;
  if (profile === 'locked') {
    if (totalBytes > limTotal) {
      addIssue(errors, 'package_too_large', `total resource bytes across paths ${totalBytes} exceeds ${limTotal}`);
    }
  } else if (totalUniqueBytes > limTotal) {
    addIssue(errors, 'package_too_large', `total unique resource bytes ${totalUniqueBytes} exceeds ${limTotal}`);
  }

  const rootFile = byPath.get('/');
  if (!rootFile) {
    addIssue(errors, 'missing_root', "tile must include index.html at the root directory (mapped to '/')");
  } else if (mediaTypeEssence(rootFile.contentType) !== 'text/html') {
    addIssue(errors, 'invalid_root_mime', `root '/' resource must have media type text/html (got '${rootFile.contentType}')`, '/');
  }

  const icons = manifest.icons;
  const requireIcon = Boolean(customRules.require_icon ?? profile === 'locked');
  const requireIconPurpose = customRules.require_icon_purpose || null;
  if (icons === undefined || icons === null || (Array.isArray(icons) && icons.length === 0)) {
    addIssue(requireIcon ? errors : warnings, 'missing_icon', 'manifest.json has no icons entry (recommended: 128x128 PNG at /icon.png)', 'manifest.json');
  } else if (!Array.isArray(icons)) {
    addIssue(errors, 'invalid_icon', "manifest 'icons' must be an array", 'manifest.json');
  } else {
    if (icons.length > MAX_ICON_COUNT) {
      addIssue(errors, 'invalid_icon', `manifest 'icons' exceeds ${MAX_ICON_COUNT} entries`, 'manifest.json');
    }
    icons.forEach((entry, idx) => {
      if (!entry || typeof entry !== 'object' || typeof entry.src !== 'string') {
        addIssue(errors, 'invalid_icon', `icons[${idx}] must be an object with string 'src'`, 'manifest.json');
        return;
      }
      if ('type' in entry) {
        addIssue(warnings, 'masl_icon_type', `icons[${idx}] should omit 'type' (MASL derives MIME type from resources)`, 'manifest.json');
      }
      if (!byPath.has(entry.src)) {
        addIssue(errors, 'missing_icon_resource', `icons[${idx}].src '${entry.src}' is not in tile resources`, entry.src);
        return;
      }
      const ilf = byPath.get(entry.src);
      if (profile === 'locked') {
        if (ilf.data.length > limIconBytes) {
          addIssue(errors, 'icon_too_large', `icon '${entry.src}' is ${ilf.data.length} bytes (locked limit ${limIconBytes})`, entry.src);
        }
        const info = inspectRasterImage(ilf.data);
        if (!info) {
          addIssue(errors, 'non_raster_icon', `icon '${entry.src}' must be a valid PNG, JPEG, or WebP raster image in locked profile`, entry.src);
        } else {
          if (info.width > limIconDim || info.height > limIconDim) {
            addIssue(errors, 'icon_too_large', `icon '${entry.src}' is ${info.width}x${info.height}px (locked limit ${limIconDim}px)`, entry.src);
          }
          if (mediaTypeEssence(ilf.contentType) !== info.mime) {
            addIssue(warnings, 'icon_mime_mismatch', `icon '${entry.src}' bytes are ${info.mime} but content-type is ${ilf.contentType}`, entry.src);
          }
        }
        if (idx === 0 && !entry.purpose) {
          addIssue(warnings, 'missing_icon_purpose', "first icon should set purpose: 'any' for native tile cards", 'manifest.json');
        }
      }
      if (requireIconPurpose && idx === 0 && entry.purpose !== requireIconPurpose) {
        addIssue(errors, 'invalid_icon_purpose', `first icon must set purpose: '${requireIconPurpose}'`, 'manifest.json');
      }
    });
  }

  if (manifest.screenshots !== undefined) {
    if (!Array.isArray(manifest.screenshots)) {
      addIssue(errors, 'invalid_screenshot', "manifest 'screenshots' must be an array", 'manifest.json');
    } else {
      manifest.screenshots.forEach((entry, idx) => {
        if (!entry || typeof entry !== 'object' || typeof entry.src !== 'string') {
          addIssue(errors, 'invalid_screenshot', `screenshots[${idx}] must be an object with string 'src'`, 'manifest.json');
          return;
        }
        if ('type' in entry) addIssue(warnings, 'masl_screenshot_type', `screenshots[${idx}] should omit 'type' per MASL`, 'manifest.json');
        if (!byPath.has(entry.src)) {
          addIssue(errors, 'missing_screenshot_resource', `screenshots[${idx}].src '${entry.src}' is not in tile resources`, entry.src);
        }
      });
    }
  }

  let hasWasm = false;
  const td = new TextDecoder('utf-8', { fatal: true });
  for (const [rpath, lf] of [...byPath.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))) {
    const essence = mediaTypeEssence(lf.contentType);
    const ext = path.extname(lf.absPath).toLowerCase();
    let isWasm = rpath.toLowerCase().endsWith('.wasm') || essence === 'application/wasm' || lf.data.subarray(0, 8).equals(WASM_MAGIC);
    let textContent = null;
    if (essence.startsWith('text/') || essence === 'application/javascript' || essence === 'application/json' || essence === 'image/svg+xml' || TEXT_EXTENSIONS.has(ext)) {
      try {
        textContent = td.decode(lf.data);
      } catch {
        textContent = null;
      }
    }
    if (textContent !== null && (essence === 'text/html' || essence === 'text/javascript' || essence === 'application/javascript' || ['.html', '.htm', '.js', '.mjs'].includes(ext))) {
      const stripped = ext === '.js' || ext === '.mjs' || essence.includes('javascript') ? stripJsComments(textContent) : textContent;
      if (WASM_API_RE.test(stripped)) isWasm = true;
    }
    if (isWasm) {
      hasWasm = true;
      if (profile === 'locked') addIssue(errors, 'wasm_forbidden', `WebAssembly detected in '${rpath}' (unavailable in locked profile)`, rpath);
    }
    if (textContent === null) continue;

    if (essence === 'text/html' || ext === '.html' || ext === '.htm') {
      if (rpath === '/') {
        if (!HEAD_CHARSET_RE.test(textContent)) addIssue(warnings, 'missing_charset', 'index.html should declare <meta charset="utf-8">', '/');
        if (!TITLE_TAG_RE.test(textContent)) addIssue(warnings, 'missing_title', 'index.html should include a non-empty <title>', '/');
      }
      if (REMOTE_SUBRESOURCE_HTML_RE.test(textContent)) addIssue(errors, 'remote_url', 'HTML loads a remote http(s):// subresource; bundle all assets locally', rpath);
      if (REMOTE_LINK_HTML_RE.test(textContent)) addIssue(errors, 'remote_url', 'HTML <link> references a remote http(s):// URL; bundle stylesheets/fonts locally', rpath);
      if (PRECONNECT_HTML_RE.test(textContent)) addIssue(errors, 'forbidden_link_rel', 'HTML uses preconnect, dns-prefetch, or manifest <link>, which is disallowed in tiles', rpath);
      if (FORBIDDEN_TAG_HTML_RE.test(textContent)) addIssue(errors, 'forbidden_element', 'HTML uses <object> or <embed>, which is blocked by tile CSP', rpath);
      if (REMOTE_BASE_HTML_RE.test(textContent)) addIssue(errors, 'forbidden_base', 'HTML <base href> must not point to an external origin', rpath);
      if (TARGET_BLANK_RE.test(textContent)) {
        addIssue(profile === 'locked' ? errors : warnings, 'target_blank', 'target="_blank" does not open windows in tiles; use standard <a href> or tp-link', rpath);
      }
      for (const m of textContent.matchAll(INTERNAL_HTML_REF_RE)) {
        const tag = m[1].toLowerCase();
        const url = m[2].trim();
        if (!url || /^(#|data:|blob:|mailto:|tel:|javascript:|(?:https?:)?\/\/)/i.test(url)) continue;
        if (tag === 'a' && /^https:/i.test(url)) continue;
        const baseDir = rpath === '/' ? '/' : rpath.slice(0, rpath.lastIndexOf('/') + 1);
        let parsed;
        try {
          parsed = new URL(url, 'https://tile.invalid' + baseDir);
        } catch {
          continue;
        }
        if (parsed.search && profile === 'locked') {
          addIssue(errors, 'query_string_forbidden', `query string on internal URL '${url}' is disallowed in locked profile`, rpath);
        }
        const targetPath = parsed.pathname;
        if (!targetPath || targetPath.toLowerCase().startsWith(RESERVED_PREFIX_LOWER + '/')) continue;
        if (!byPath.has(targetPath)) {
          addIssue(errors, 'broken_reference', `HTML references '${url}' (resolved '${targetPath}'), which is not in tile resources`, rpath);
        }
      }
    }

    if (essence === 'text/css' || ext === '.css' || essence === 'text/html') {
      if (REMOTE_CSS_URL_RE.test(textContent)) addIssue(errors, 'remote_url', 'CSS loads a remote http(s):// URL; bundle fonts and images locally', rpath);
      if ((fitMode === 'height' || fitMode === 'both') && ROOT_VH_CSS_RE.test(textContent)) {
        addIssue(warnings, 'fit_viewport_height', 'avoid height: 100%/100vh on html/body when sizing.fit tracks height', rpath);
      }
    }

    if (essence === 'text/javascript' || essence === 'application/javascript' || essence === 'text/html' || ['.js', '.mjs', '.html', '.htm'].includes(ext)) {
      const code = ext === '.js' || ext === '.mjs' ? stripJsComments(textContent) : textContent;
      if (REMOTE_FETCH_JS_RE.test(code) || NETWORK_API_JS_RE.test(code)) addIssue(errors, 'network_api', 'script attempts outbound network access (blocked in tiles)', rpath);
      if (SW_REG_JS_RE.test(code)) addIssue(errors, 'service_worker', 'tiles must not register their own service worker', rpath);
      if (SHARED_WORKER_JS_RE.test(code) || BLOB_WORKER_JS_RE.test(code)) addIssue(errors, 'forbidden_worker', 'SharedWorker and blob:/data: Workers are forbidden in tiles', rpath);
      if (SYNC_XHR_JS_RE.test(code)) addIssue(errors, 'sync_xhr', 'synchronous XMLHttpRequest is refused by tile runtimes', rpath);
      if (profile === 'locked' && ANY_WORKER_JS_RE.test(code)) addIssue(errors, 'worker_forbidden', 'Web Workers are disabled in locked profile', rpath);
      if (STORAGE_JS_RE.test(code)) {
        addIssue(
          profile === 'locked' ? errors : warnings,
          'ephemeral_storage',
          profile === 'locked'
            ? 'browser storage (localStorage/sessionStorage/IndexedDB/caches/cookies) is unavailable in locked profile'
            : 'browser storage is wiped on reload in tiles; persist state via a host protocol instead',
          rpath
        );
      }
      if (WINDOW_OPEN_RE.test(code)) {
        addIssue(profile === 'locked' ? errors : warnings, 'window_open', 'window.open() returns null in tiles; use tp-link openLink() instead', rpath);
      }
      if (profile === 'locked' && INTERNAL_JS_QUERY_RE.test(code)) {
        addIssue(errors, 'query_string_forbidden', 'query string in internal fetch() path is disallowed in locked profile', rpath);
      }
    }
  }

  const sortedByPath = [...byPath.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  for (const rule of customRules.forbid_patterns || []) {
    if (!rule || !rule.pattern) continue;
    let pat;
    let fileRe;
    try {
      pat = new RegExp(String(rule.pattern));
      fileRe = rule.files ? new RegExp(String(rule.files)) : null;
    } catch (err) {
      throw new TileKitError('invalid_rules', `invalid regex in forbid_patterns: ${err.message}`);
    }
    for (const [rpath, lf] of sortedByPath) {
      if (fileRe && !fileRe.test(rpath) && !fileRe.test(lf.relFile)) continue;
      let txt;
      try {
        txt = td.decode(lf.data);
      } catch {
        continue;
      }
      if (pat.test(txt)) {
        addIssue(rule.severity === 'warning' ? warnings : errors, String(rule.id || 'custom_forbid'), String(rule.message || `matched forbidden pattern ${rule.pattern}`), rpath);
      }
    }
  }

  for (const rule of customRules.require_patterns || []) {
    if (!rule || !rule.pattern) continue;
    let pat;
    let fileRe;
    try {
      pat = new RegExp(String(rule.pattern));
      fileRe = rule.files ? new RegExp(String(rule.files)) : null;
    } catch (err) {
      throw new TileKitError('invalid_rules', `invalid regex in require_patterns: ${err.message}`);
    }
    let matched = false;
    for (const [rpath, lf] of sortedByPath) {
      if (fileRe && !fileRe.test(rpath) && !fileRe.test(lf.relFile)) continue;
      try {
        if (pat.test(td.decode(lf.data))) {
          matched = true;
          break;
        }
      } catch {
        continue;
      }
    }
    if (!matched) {
      addIssue(rule.severity === 'warning' ? warnings : errors, String(rule.id || 'custom_require'), String(rule.message || `missing required pattern ${rule.pattern}`));
    }
  }

  let manifestDrislBytes = 0;
  if (!errors.length) {
    try {
      manifestDrislBytes = encodeDrisl(buildCarHeaderObj(loaded, allowedHeaders), limManifest).length;
    } catch (err) {
      addIssue(errors, err.code || 'invalid_drisl', err.message, err.resourcePath || null);
    }
  }

  return {
    ok: errors.length === 0,
    profile,
    errors,
    warnings,
    left_out: loaded.leftOut,
    stats: {
      resource_count: byPath.size,
      unique_blob_count: uniqueCids.size,
      total_bytes: totalBytes,
      total_unique_bytes: totalUniqueBytes,
      manifest_drisl_bytes: manifestDrislBytes,
      has_wasm: hasWasm,
    },
  };
}

// ============================================================================
// Subcommands
// ============================================================================

function assertNoSymlinkInPath(rootDir, relPosix) {
  const rootReal = fs.realpathSync(rootDir);
  const parts = relPosix.split('/').filter((p) => p && p !== '.');
  let cur = rootReal;
  for (const part of parts) {
    if (part === '..') throw new TileKitError('invalid_path', `path traversal disallowed: ${relPosix}`);
    cur = path.join(cur, part);
    if (fs.existsSync(cur)) {
      if (fs.lstatSync(cur).isSymbolicLink()) {
        throw new TileKitError('symlink_forbidden', `refusing to write through symbolic link: ${relPosix}`);
      }
    }
  }
  const parentDir = path.dirname(cur);
  if (fs.existsSync(parentDir)) {
    const parentReal = fs.realpathSync(parentDir);
    if (parentReal !== rootReal && !parentReal.startsWith(rootReal + path.sep)) {
      throw new TileKitError('invalid_path', `refusing to write outside target directory: ${relPosix}`);
    }
  }
  return cur;
}

function copyDirRecursive(srcDir, dstDir, created, baseDir = dstDir) {
  for (const ent of fs.readdirSync(srcDir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
    const sp = path.join(srcDir, ent.name);
    if (ent.isSymbolicLink()) {
      throw new TileKitError('symlink_forbidden', `refusing to copy symlink from template: ${ent.name}`);
    }
    const rel = path.relative(baseDir, path.join(dstDir, ent.name)).split(path.sep).join('/');
    if (ent.isDirectory()) {
      const dp = assertNoSymlinkInPath(baseDir, rel);
      fs.mkdirSync(dp, { recursive: true });
      copyDirRecursive(sp, dp, created, baseDir);
    } else if (ent.isFile()) {
      const dp = assertNoSymlinkInPath(baseDir, rel);
      fs.mkdirSync(path.dirname(dp), { recursive: true });
      fs.copyFileSync(sp, dp);
      created.push(rel);
    } else {
      throw new TileKitError('symlink_forbidden', `refusing to copy non-regular file from template: ${ent.name}`);
    }
  }
}

function cmdInit(opts) {
  if (opts.themeColor && !HEX_COLOR_RE.test(opts.themeColor)) {
    throw new TileKitError('invalid_color', `--theme-color must be #RGB or #RRGGBB (got '${opts.themeColor}')`);
  }
  if (opts.bgColor && !HEX_COLOR_RE.test(opts.bgColor)) {
    throw new TileKitError('invalid_color', `--bg-color must be #RGB or #RRGGBB (got '${opts.bgColor}')`);
  }
  const rawTarget = path.resolve(opts.dir);
  if (fs.existsSync(rawTarget) && fs.lstatSync(rawTarget).isSymbolicLink()) {
    throw new TileKitError('symlink_forbidden', `target directory must not be a symlink: ${opts.dir}`);
  }
  if (fs.existsSync(rawTarget) && fs.readdirSync(rawTarget).length > 0 && !opts.force) {
    throw new TileKitError('target_not_empty', `directory '${opts.dir}' is not empty (pass --force to overwrite)`);
  }
  let templateDir;
  if (opts.template) {
    const rawTmpl = path.resolve(opts.template);
    if (!fs.existsSync(rawTmpl) || !fs.statSync(rawTmpl).isDirectory()) {
      throw new TileKitError('missing_template', `template directory not found: ${opts.template}`);
    }
    templateDir = fs.realpathSync(rawTmpl);
    if (rawTarget === templateDir || rawTarget.startsWith(templateDir + path.sep)) {
      throw new TileKitError('invalid_path', 'target directory cannot be inside the template directory');
    }
  } else {
    templateDir = path.resolve(__dirname, '..', 'assets', 'starter');
  }
  fs.mkdirSync(rawTarget, { recursive: true });
  const target = fs.realpathSync(rawTarget);
  const created = [];
  const safeName = String(opts.name).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  if (fs.existsSync(templateDir) && fs.statSync(templateDir).isDirectory()) {
    copyDirRecursive(templateDir, target, created, target);
  } else {
    fs.writeFileSync(
      assertNoSymlinkInPath(target, 'index.html'),
      `<!doctype html>\n<html lang="en">\n<head>\n  <meta charset="utf-8">\n  <meta name="viewport" content="width=device-width, initial-scale=1">\n  <title>${safeName}</title>\n  <link rel="icon" href="/icon.png">\n  <link rel="stylesheet" href="/style.css">\n</head>\n<body>\n  <main><h1 id="title">${safeName}</h1><p id="status">Ready.</p></main>\n  <script type="module" src="/app.js"></script>\n</body>\n</html>\n`
    );
    fs.writeFileSync(assertNoSymlinkInPath(target, 'style.css'), ':root { color-scheme: light dark; font-family: system-ui, sans-serif; }\nbody { margin: 0; padding: 1rem; }\n');
    fs.writeFileSync(
      assertNoSymlinkInPath(target, 'app.js'),
      "const status = document.getElementById('status');\ntry {\n  const data = await import('/.well-known/web-tiles/data.js');\n  data.addDataHandler((payload) => { status.textContent = JSON.stringify(payload); });\n  data.listen();\n} catch {\n  status.textContent = 'Running standalone.';\n}\n"
    );
    created.push('index.html', 'style.css', 'app.js');
  }

  const mpath = assertNoSymlinkInPath(target, 'manifest.json');
  const manifest = fs.existsSync(mpath) ? JSON.parse(fs.readFileSync(mpath, 'utf8')) : {};
  manifest.name = opts.name;
  if (opts.description) manifest.description = opts.description;
  else if (!('description' in manifest)) manifest.description = `Interactive Web Tile: ${opts.name}.`;
  if (opts.themeColor) manifest.theme_color = opts.themeColor;
  else if (!('theme_color' in manifest)) manifest.theme_color = '#1D4ED8';
  if (opts.bgColor) manifest.background_color = opts.bgColor;
  else if (!('background_color' in manifest)) manifest.background_color = '#FFFFFF';
  if (!('icons' in manifest)) manifest.icons = [{ src: '/icon.png', sizes: '128x128', purpose: 'any' }];
  if (!('sizing' in manifest)) manifest.sizing = { width: 480, height: 360 };
  fs.writeFileSync(mpath, JSON.stringify(manifest, null, 2) + '\n');
  if (!created.includes('manifest.json')) created.push('manifest.json');

  const idxPath = assertNoSymlinkInPath(target, 'index.html');
  if (fs.existsSync(idxPath) && opts.name) {
    let htmlTxt = fs.readFileSync(idxPath, 'utf8');
    htmlTxt = htmlTxt.replace(/<title>[\s\S]*?<\/title>/, () => `<title>${safeName}</title>`);
    htmlTxt = htmlTxt.replace(/(<h1\b[^>]*id="title"[^>]*>)[\s\S]*?(<\/h1>)/, (_m, a, b) => `${a}${safeName}${b}`);
    fs.writeFileSync(idxPath, htmlTxt);
  }

  const cssPath = assertNoSymlinkInPath(target, 'style.css');
  if (fs.existsSync(cssPath) && (opts.themeColor || opts.bgColor)) {
    let cssTxt = fs.readFileSync(cssPath, 'utf8');
    if (opts.themeColor) cssTxt = cssTxt.replace(/(--accent:\s*)#[0-9a-fA-F]{3,6}(;)/, (_m, a, b) => `${a}${opts.themeColor}${b}`);
    if (opts.bgColor) cssTxt = cssTxt.replace(/(--bg:\s*)#[0-9a-fA-F]{3,6}(;)/, (_m, a, b) => `${a}${opts.bgColor}${b}`);
    fs.writeFileSync(cssPath, cssTxt);
  }

  const iconPath = assertNoSymlinkInPath(target, 'icon.png');
  if (!fs.existsSync(iconPath) || opts.themeColor || opts.iconText) {
    fs.writeFileSync(iconPath, renderIconPng(128, manifest.theme_color || '#1D4ED8', '#FFFFFF', opts.iconText || null));
    if (!created.includes('icon.png')) created.push('icon.png');
  }
  return { ok: true, dir: target, files: [...new Set(created)].sort() };
}

function cmdValidate(opts) {
  const report = validateTileDir(opts.dir, {
    profile: opts.profile,
    rulesPath: opts.rules,
    maxTotalBytes: opts.maxTotal,
    maxAssetBytes: opts.maxAsset,
    maxResources: opts.maxResources,
  });
  if (opts.strict && report.warnings.length > 0) report.ok = false;
  return report;
}

function cmdPack(opts) {
  const outPath = path.resolve(opts.output);
  const loaded = loadTileDirectory(opts.dir, { excludePath: outPath, allowGit: opts.force });
  const validation = validateTileDir(opts.dir, {
    profile: opts.profile,
    rulesPath: opts.rules,
    maxTotalBytes: opts.maxTotal,
    maxAssetBytes: opts.maxAsset,
    maxResources: opts.maxResources,
    excludePath: outPath,
  });
  if (opts.strict && validation.warnings.length > 0) {
    validation.ok = false;
  }
  if (!validation.ok) {
    return { ok: false, error: 'validation failed; fix errors before packing', errors: validation.errors, warnings: validation.warnings };
  }
  const effectiveLocked = validation.profile === 'locked';
  let allowed = effectiveLocked ? LOCKED_ALLOWED_HEADERS : DASL_ALLOWED_HEADERS;
  let limTotal = opts.maxTotal ?? (effectiveLocked ? LOCKED_MAX_TOTAL_BYTES : DEFAULT_MAX_TOTAL_BYTES);
  let limAsset = opts.maxAsset ?? (effectiveLocked ? LOCKED_MAX_ASSET_BYTES : DEFAULT_MAX_ASSET_BYTES);
  let limManifest = DEFAULT_MAX_MANIFEST_BYTES;
  let limResources = opts.maxResources ?? (effectiveLocked ? LOCKED_MAX_RESOURCE_COUNT : DEFAULT_MAX_RESOURCE_COUNT);
  if (opts.rules && fs.existsSync(opts.rules)) {
    try {
      const cr = JSON.parse(fs.readFileSync(opts.rules, 'utf8'));
      if (cr && typeof cr === 'object') {
        if (Array.isArray(cr.allowed_headers)) allowed = new Set(cr.allowed_headers);
        if (cr.limits && typeof cr.limits === 'object') {
          if (opts.maxTotal === null && 'max_total_bytes' in cr.limits) limTotal = Number(cr.limits.max_total_bytes);
          if (opts.maxAsset === null && 'max_asset_bytes' in cr.limits) limAsset = Number(cr.limits.max_asset_bytes);
          if ('max_manifest_bytes' in cr.limits) limManifest = Number(cr.limits.max_manifest_bytes);
          if (opts.maxResources === null && 'max_resources' in cr.limits) limResources = Number(cr.limits.max_resources);
        }
      }
    } catch {
      // already validated above
    }
  }
  const headerObj = buildCarHeaderObj(loaded, allowed);
  const headerBytes = encodeDrisl(headerObj, limManifest);
  const manifestCid = drislCid(headerBytes);

  const sortedFiles = [...loaded.files].sort((a, b) => {
    if (a.resourcePath === '/') return -1;
    if (b.resourcePath === '/') return 1;
    return a.resourcePath < b.resourcePath ? -1 : a.resourcePath > b.resourcePath ? 1 : 0;
  });
  const orderedBlocks = sortedFiles.map((lf) => [rawCid(lf.data), lf.data]);
  const carBytes = encodeCarV1(headerBytes, orderedBlocks);

  parseCarV1(carBytes, limTotal, limAsset, limManifest, Math.max(limResources * 2, DEFAULT_MAX_RESOURCE_COUNT * 2));

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, carBytes);

  return {
    ok: true,
    output: outPath,
    manifest_cid: manifestCid.toString(),
    car_bytes: carBytes.length,
    sha256: crypto.createHash('sha256').update(carBytes).digest('hex'),
    resource_count: sortedFiles.length,
    unique_blocks: new Set(orderedBlocks.map(([c]) => c.key)).size,
    warnings: validation.warnings,
    left_out: loaded.leftOut,
  };
}

function toJsonFriendly(val) {
  if (typeof val === 'bigint') return val.toString();
  if (val instanceof CidLink) return { $link: val.toString() };
  if (Buffer.isBuffer(val)) return { $bytes: val.toString('base64') };
  if (Array.isArray(val)) return val.map(toJsonFriendly);
  if (val && typeof val === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(val)) out[k] = toJsonFriendly(v);
    return out;
  }
  return val;
}

function extractSrcCid(entry) {
  if (!entry || typeof entry !== 'object') throw new TileKitError('invalid_drisl', 'resource entry must be a map');
  if (entry.src instanceof CidLink) {
    if (entry.src.codec !== CODEC_RAW) throw new TileKitError('invalid_drisl', 'resource src CID must use raw codec 0x55');
    return entry.src;
  }
  if (entry.src && typeof entry.src === 'object' && entry.src.$type === 'blob' && entry.src.ref instanceof CidLink) {
    if (entry.src.ref.codec !== CODEC_RAW) throw new TileKitError('invalid_drisl', 'ATProto blob ref must use raw codec 0x55');
    return entry.src.ref;
  }
  throw new TileKitError('invalid_drisl', "resource entry missing valid CID 'src'");
}

const MAX_CAR_FILE_BYTES = DEFAULT_MAX_TOTAL_BYTES + DEFAULT_MAX_MANIFEST_BYTES + 2 * 1024 * 1024;

function readCarFileBounded(tilePathStr) {
  const inPath = path.resolve(tilePathStr);
  if (!fs.existsSync(inPath) || !fs.statSync(inPath).isFile()) {
    throw new TileKitError('missing_file', `tile archive not found: ${tilePathStr}`);
  }
  const st = fs.statSync(inPath);
  if (st.size > MAX_CAR_FILE_BYTES) {
    throw new TileKitError('package_too_large', `tile archive exceeds maximum readable size of ${MAX_CAR_FILE_BYTES} bytes`);
  }
  return [inPath, fs.readFileSync(inPath)];
}

function cmdInspect(opts) {
  const [inPath, raw] = readCarFileBounded(opts.tile);
  const parsed = parseCarV1(raw);
  const resMap = parsed.manifest.resources;
  if (!resMap || typeof resMap !== 'object' || !Object.hasOwn(resMap, '/')) {
    throw new TileKitError('missing_root', "manifest missing resources map or '/' entry");
  }
  const rKeys = Object.keys(resMap);
  if (rKeys.length > DEFAULT_MAX_RESOURCE_COUNT) {
    throw new TileKitError('too_many_resources', `manifest lists ${rKeys.length} resources (max ${DEFAULT_MAX_RESOURCE_COUNT})`);
  }
  const referenced = new Set();
  const resourcesOut = [];
  for (const rpath of Object.keys(resMap).sort()) {
    const perr = validateResourcePath(rpath);
    if (perr) throw new TileKitError(perr[0], perr[1], rpath);
    const entry = resMap[rpath];
    const cid = extractSrcCid(entry);
    const block = parsed.rawBlocks.get(cid.key);
    if (!block) throw new TileKitError('missing_resource', `missing CAR block for resource '${rpath}'`, rpath);
    referenced.add(cid.key);
    const ct = String(entry['content-type'] || 'application/octet-stream');
    if (rpath === '/' && mediaTypeEssence(ct) !== 'text/html') {
      throw new TileKitError('invalid_root_mime', `root '/' must be text/html, got '${ct}'`, '/');
    }
    resourcesOut.push({ path: rpath, cid: cid.toString(), bytes: block.data.length, content_type: ct });
  }
  for (const key of parsed.rawBlocks.keys()) {
    if (!referenced.has(key)) throw new TileKitError('unreferenced_block', 'CAR contains unreferenced block(s)');
  }
  const metaClean = {};
  for (const [k, v] of Object.entries(parsed.manifest)) {
    if (k !== 'resources' && k !== 'version' && k !== 'roots') metaClean[k] = toJsonFriendly(v);
  }
  let totalUnique = 0;
  for (const b of parsed.rawBlocks.values()) totalUnique += b.data.length;
  return {
    ok: true,
    file: inPath,
    car_bytes: raw.length,
    sha256: crypto.createHash('sha256').update(raw).digest('hex'),
    manifest_cid: parsed.manifestCid.toString(),
    manifest_bytes: parsed.manifestBytes.length,
    inline_header: parsed.inlineHeader,
    manifest: metaClean,
    resource_count: resourcesOut.length,
    unique_blocks: parsed.rawBlocks.size,
    total_unique_bytes: totalUnique,
    resources: resourcesOut,
  };
}

function cmdUnpack(opts) {
  const [, raw] = readCarFileBounded(opts.tile);
  const rawOut = path.resolve(opts.output);
  if (fs.existsSync(rawOut) && fs.lstatSync(rawOut).isSymbolicLink()) {
    throw new TileKitError('symlink_forbidden', `output directory must not be a symlink: ${opts.output}`);
  }
  if (fs.existsSync(rawOut) && fs.readdirSync(rawOut).length > 0 && !opts.force) {
    throw new TileKitError('target_not_empty', `output directory '${opts.output}' is not empty (pass --force to overwrite)`);
  }
  const parsed = parseCarV1(raw);
  const resMap = parsed.manifest.resources;
  if (!resMap || typeof resMap !== 'object' || !Object.hasOwn(resMap, '/')) {
    throw new TileKitError('missing_root', "manifest missing resources map or '/' entry");
  }
  const sortedKeys = Object.keys(resMap).sort();
  if (sortedKeys.length > DEFAULT_MAX_RESOURCE_COUNT) {
    throw new TileKitError('too_many_resources', `manifest lists ${sortedKeys.length} resources (max ${DEFAULT_MAX_RESOURCE_COUNT})`);
  }

  // Pre-flight validation of every resource path, collision, root MIME, and total extracted bytes
  const planned = [];
  const seenLower = new Set();
  const dirPrefixes = new Set();
  const fileRels = new Set();
  const referenced = new Set();
  let totalExtracted = 0;

  for (const rpath of sortedKeys) {
    const perr = validateResourcePath(rpath);
    if (perr) throw new TileKitError(perr[0], perr[1], rpath);
    const rlower = rpath.toLowerCase();
    if (rlower === '/index.html' || rlower === '/manifest.json') {
      throw new TileKitError('duplicate_path', `resource path '${rpath}' collides with reserved source file during unpack`, rpath);
    }
    const entry = resMap[rpath];
    const cid = extractSrcCid(entry);
    const block = parsed.rawBlocks.get(cid.key);
    if (!block) throw new TileKitError('missing_resource', `missing CAR block for resource '${rpath}'`, rpath);
    const ct = String(entry['content-type'] || 'application/octet-stream');
    if (rpath === '/' && mediaTypeEssence(ct) !== 'text/html') {
      throw new TileKitError('invalid_root_mime', `root '/' must be text/html, got '${ct}'`, '/');
    }
    const rel = rpath === '/' ? 'index.html' : rpath.slice(1);
    const relLower = rel.toLowerCase();
    if (seenLower.has(relLower)) {
      throw new TileKitError('duplicate_path', `case-colliding resource path: '${rpath}'`, rpath);
    }
    seenLower.add(relLower);
    fileRels.add(relLower);
    const segs = relLower.split('/');
    for (let i = 1; i < segs.length; i++) dirPrefixes.add(segs.slice(0, i).join('/'));
    totalExtracted += block.data.length;
    if (totalExtracted > DEFAULT_MAX_TOTAL_BYTES) {
      throw new TileKitError('package_too_large', `unpacked bytes exceed ${DEFAULT_MAX_TOTAL_BYTES} byte safety cap`);
    }
    referenced.add(cid.key);
    planned.push({ rpath, rel, block, entry });
  }
  for (const f of fileRels) {
    if (dirPrefixes.has(f)) throw new TileKitError('invalid_path', 'resource paths contain file/directory collision');
  }
  if (referenced.size !== parsed.rawBlocks.size) {
    throw new TileKitError('unreferenced_block', 'CAR contains unreferenced block(s)');
  }

  fs.mkdirSync(rawOut, { recursive: true });
  const outDir = fs.realpathSync(rawOut);
  const destinations = planned.map((item) => ({ ...item, dest: assertNoSymlinkInPath(outDir, item.rel) }));
  const manifestDest = assertNoSymlinkInPath(outDir, 'manifest.json');

  const written = [];
  const overrides = {};
  for (const { rpath, rel, dest, block, entry } of destinations) {
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, block.data);
    written.push(rel);

    const extra = {};
    for (const [k, v] of Object.entries(entry)) {
      if (k !== 'src' && typeof v === 'string') extra[k] = v;
    }
    const guessed = guessContentType(dest);
    if (Object.keys(extra).some((k) => k !== 'content-type') || extra['content-type'] !== guessed) {
      overrides[rpath] = extra;
    }
  }

  const cleanManifest = {};
  for (const [k, v] of Object.entries(parsed.manifest)) {
    if (k !== 'resources' && k !== 'version' && k !== 'roots') cleanManifest[k] = toJsonFriendly(v);
  }
  if (Object.keys(overrides).length) cleanManifest.resources = overrides;
  fs.writeFileSync(manifestDest, JSON.stringify(cleanManifest, null, 2) + '\n');
  written.push('manifest.json');
  return { ok: true, manifest_cid: parsed.manifestCid.toString(), output: outDir, files: written.sort() };
}

function cmdIcon(opts) {
  const outPath = path.resolve(opts.output);
  const png = renderIconPng(opts.size, opts.bg, opts.fg, opts.text, opts.shape);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, png);
  return {
    ok: true,
    output: outPath,
    bytes: png.length,
    size: `${opts.size}x${opts.size}`,
    sha256: crypto.createHash('sha256').update(png).digest('hex'),
  };
}

// ============================================================================
// Local Preview Host
// ============================================================================

function buildDataJs(promiseReply) {
  const pr = promiseReply ? 'true' : 'false';
  return `// Local preview mock for /.well-known/web-tiles/data.js (DASL tp-data)
const handlers = new Set();
let listening = false;
function dispatch(payload) {
  for (const fn of [...handlers]) {
    try { fn(structuredClone(payload)); } catch (err) { console.error('tp-data handler error:', err); }
  }
}
export function addDataHandler(fn) { if (typeof fn === 'function') handlers.add(fn); }
export function removeDataHandler(fn) { handlers.delete(fn); }
export function listen() {
  if (listening) return;
  listening = true;
  const es = new EventSource('/__preview/stream');
  es.onmessage = (ev) => { try { dispatch(JSON.parse(ev.data).payload); } catch (err) { console.error(err); } };
  let sentReady = false;
  const sendReady = () => {
    if (sentReady) return;
    sentReady = true;
    fetch('/__preview/ready', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ direct: true }),
    })
      .then((res) => res.json().catch(() => ({})))
      .then((body) => {
        if (Array.isArray(body.replies)) {
          for (const reply of body.replies) dispatch(reply);
        }
      })
      .catch(() => {});
  };
  es.onopen = sendReady;
  setTimeout(sendReady, 250);
}
export function sendData(payload) {
  const cloned = structuredClone(payload);
  const req = fetch('/__preview/data', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ payload: cloned }),
  }).then(async (res) => {
    const body = await res.json().catch(() => ({}));
    if (Array.isArray(body.replies)) {
      for (const reply of body.replies) dispatch(reply);
      if (${pr} && body.replies.length > 0) return structuredClone(body.replies[0]);
    }
    return undefined;
  });
  if (${pr}) return req;
  req.catch(() => {});
  return undefined;
}
`;
}

function buildSizeJs(sizing) {
  const initW = Number.isInteger(sizing?.width) ? sizing.width : 480;
  const initH = Number.isInteger(sizing?.height) ? sizing.height : 360;
  const minW = Number.isInteger(sizing?.minWidth) ? sizing.minWidth : 48;
  const minH = Number.isInteger(sizing?.minHeight) ? sizing.minHeight : 48;
  const maxW = Number.isInteger(sizing?.maxWidth) ? sizing.maxWidth : 1280;
  const maxH = Number.isInteger(sizing?.maxHeight) ? sizing.maxHeight : 2400;
  return `// Local preview mock for /.well-known/web-tiles/size.js (DASL tp-size)
const handlers = new Set();
const limits = { minWidth: ${minW}, minHeight: ${minH}, maxWidth: ${maxW}, maxHeight: ${maxH} };
let current = { width: ${initW}, height: ${initH}, limits };
const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, Math.round(v)));
export function addSizeHandler(fn) { if (typeof fn === 'function') handlers.add(fn); }
export function removeSizeHandler(fn) { handlers.delete(fn); }
export function listen() {
  fetch('/__preview/event', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ protocol: 'size', kind: 'ready', payload: current }) }).catch(() => {});
  for (const fn of [...handlers]) { try { fn(structuredClone(current)); } catch (err) { console.error(err); } }
}
export async function requestSize(req = {}) {
  const nextW = typeof req.width === 'number' ? clamp(req.width, limits.minWidth, limits.maxWidth) : current.width;
  const nextH = typeof req.height === 'number' ? clamp(req.height, limits.minHeight, limits.maxHeight) : current.height;
  current = { width: nextW, height: nextH, limits };
  await fetch('/__preview/event', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ protocol: 'size', kind: 'request', payload: { requested: req, granted: current } }) }).catch(() => {});
  for (const fn of [...handlers]) { try { fn(structuredClone(current)); } catch (err) { console.error(err); } }
  return structuredClone(current);
}
export function fitContent(opts = { height: true }) {
  const wantW = Boolean(opts && opts.width);
  const wantH = opts && 'height' in opts ? Boolean(opts.height) : true;
  const measure = () => {
    const r = document.documentElement.getBoundingClientRect();
    const req = {};
    if (wantW) req.width = Math.ceil(r.width);
    if (wantH) req.height = Math.ceil(r.height);
    if (Object.keys(req).length) requestSize(req);
  };
  const ro = typeof ResizeObserver === 'function' ? new ResizeObserver(measure) : null;
  if (ro) ro.observe(document.documentElement);
  measure();
  return () => { if (ro) ro.disconnect(); };
}
`;
}

function buildLinkJs(allowLinks) {
  const openedStr = allowLinks ? 'true' : 'false';
  return `// Local preview mock for /.well-known/web-tiles/link.js (DASL tp-link)
export async function openLink(url) {
  if (typeof url !== 'string' || !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(url)) {
    throw new TypeError('openLink requires an absolute URL');
  }
  await fetch('/__preview/event', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ protocol: 'link', kind: 'open', payload: { url, opened: ${openedStr} } }) }).catch(() => {});
  return { opened: ${openedStr} };
}
`;
}

class MockSubprocess {
  constructor(scriptPath, extraArgs, timeoutMs = 10000) {
    const resolved = path.resolve(scriptPath);
    if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
      throw new TileKitError('missing_mock_handler', `mock handler file not found: ${scriptPath}`);
    }
    const ext = path.extname(resolved);
    const cmd = ext === '.py' ? 'python3' : ext === '.mjs' || ext === '.js' ? process.execPath : resolved;
    const args = ext === '.py' || ext === '.mjs' || ext === '.js' ? [resolved, ...extraArgs] : extraArgs;
    this.timeoutMs = timeoutMs;
    this.proc = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'inherit'] });
    this.rl = readline.createInterface({ input: this.proc.stdout });
    this.pending = [];
    this.queue = Promise.resolve();
    this.rl.on('line', (line) => {
      const resolve = this.pending.shift();
      if (resolve) resolve(line);
    });
    const failAll = () => {
      while (this.pending.length) this.pending.shift()('');
    };
    this.proc.on('exit', failAll);
    this.proc.on('error', failAll);
  }
  call(eventObj) {
    const run = async () => {
      if (this.proc.exitCode !== null || !this.proc.stdin.writable) return [];
      let timer;
      const linePromise = new Promise((resolve) => {
        const wrapped = (val) => {
          clearTimeout(timer);
          resolve(val);
        };
        timer = setTimeout(() => {
          const idx = this.pending.indexOf(wrapped);
          if (idx >= 0) this.pending.splice(idx, 1);
          resolve('');
        }, this.timeoutMs);
        this.pending.push(wrapped);
      });
      try {
        this.proc.stdin.write(JSON.stringify(eventObj) + '\n');
      } catch {
        return [];
      }
      const line = await linePromise;
      if (!line) return [];
      try {
        const resp = JSON.parse(line);
        if (resp && typeof resp === 'object') {
          if (Array.isArray(resp.replies)) return resp.replies;
          if ('reply' in resp) return [resp.reply];
        }
      } catch {
        return [];
      }
      return [];
    };
    const next = this.queue.then(run, run);
    this.queue = next.catch(() => {});
    return next;
  }
  close() {
    if (this.proc.exitCode === null) this.proc.kill();
  }
}

function evalMockData(mockCfg, eventName, payload = null) {
  if (mockCfg === null || mockCfg === undefined) return [];
  if (eventName === 'ready') {
    if (typeof mockCfg === 'object' && !Array.isArray(mockCfg) && ('on_ready' in mockCfg || 'responses' in mockCfg || 'echo' in mockCfg)) {
      if (Array.isArray(mockCfg.on_ready)) return [...mockCfg.on_ready];
      return mockCfg.on_ready !== undefined && mockCfg.on_ready !== null ? [mockCfg.on_ready] : [];
    }
    return [mockCfg];
  }
  if (eventName === 'data' && typeof mockCfg === 'object' && !Array.isArray(mockCfg)) {
    if (mockCfg.responses && typeof mockCfg.responses === 'object' && payload && typeof payload === 'object') {
      for (const kf of ['op', 'type', 'action', 'method']) {
        const kv = payload[kf];
        if (typeof kv === 'string' && Object.hasOwn(mockCfg.responses, kv)) {
          const reply = structuredClone(mockCfg.responses[kv]);
          if ('id' in payload && reply && typeof reply === 'object' && !('id' in reply)) reply.id = payload.id;
          return [reply];
        }
      }
    }
    if (mockCfg.echo) return [{ echo: payload }];
  }
  return [];
}

const MAX_POST_BYTES = 1024 * 1024;

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let tooLarge = false;
    req.on('data', (c) => {
      total += c.length;
      if (total > MAX_POST_BYTES) {
        tooLarge = true;
        req.destroy();
        reject(Object.assign(new Error('request body too large'), { status: 413 }));
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!tooLarge) resolve(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', (err) => {
      if (!tooLarge) reject(err);
    });
  });
}

async function cmdPreview(opts) {
  const tileDir = path.resolve(opts.dir);
  const initial = loadTileDirectory(tileDir, { allowGit: true });
  if (!initial.files.some((f) => f.resourcePath === '/')) {
    throw new TileKitError('missing_root', 'index.html is required to preview a tile');
  }
  const lockedMode = Boolean(opts.locked || opts.strict);
  let mockDataCfg = null;
  if (opts.mockData) {
    try {
      mockDataCfg = JSON.parse(fs.readFileSync(opts.mockData, 'utf8'));
    } catch (err) {
      throw new TileKitError('invalid_mock_data', `failed to load --mock-data '${opts.mockData}': ${err.message}`);
    }
  }
  const mockProc = opts.mockHandler ? new MockSubprocess(opts.mockHandler, opts.handlerArgs || []) : null;

  const events = [];
  const sseClients = new Set();
  const maxEvents = 1000;
  const loopbackHosts = new Set(['127.0.0.1', 'localhost', '::1']);
  const isLoopback = loopbackHosts.has(opts.host);
  const allowedResourceHeaders = new Set(
    [...(lockedMode ? LOCKED_ALLOWED_HEADERS : DASL_ALLOWED_HEADERS)].filter(
      (h) => h !== 'content-security-policy' && h !== 'content-encoding' && h !== 'content-type'
    )
  );
  const safeHdrToken = (v) => typeof v === 'string' && !/[\r\n\0]/.test(v);
  let boundPort = 0;

  const recordEvent = (ev) => {
    events.push({ ...ev, ts: Date.now() / 1000 });
    if (events.length > maxEvents) events.splice(0, events.length - maxEvents);
  };
  const broadcast = (payload) => {
    const msg = `data: ${JSON.stringify({ payload })}\n\n`;
    for (const res of [...sseClients]) {
      try {
        res.write(msg);
      } catch {
        sseClients.delete(res);
      }
    }
  };

  const csp = lockedMode
    ? "default-src 'self' blob: data:; script-src 'self' blob: data: 'unsafe-inline' 'unsafe-eval'; style-src 'self' blob: data: 'unsafe-inline'; connect-src 'self'; worker-src 'none'; frame-src 'self' blob: data:; form-action 'self'; manifest-src 'none'; object-src 'none'; base-uri 'self'"
    : "default-src 'self' blob: data:; script-src 'self' blob: data: 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval'; style-src 'self' blob: data: 'unsafe-inline'; connect-src 'self' blob: data:; frame-src 'self' blob: data:; form-action 'self'; manifest-src 'none'; object-src 'none'; base-uri 'self'";

  const dataJs = Buffer.from(buildDataJs(opts.promiseReply), 'utf8');
  const sizeJs = Buffer.from(buildSizeJs(initial.manifest.sizing || {}), 'utf8');
  const linkJs = Buffer.from(buildLinkJs(opts.allowLinks), 'utf8');

  const sendBytes = (res, status, body, ct, extra = {}, applyPolicy = true) => {
    const safeCt = safeHdrToken(ct) ? ct : 'application/octet-stream';
    const headers = { 'Content-Type': safeCt, 'Content-Length': String(body.length), 'Cache-Control': 'no-store' };
    for (const [hk, hv] of Object.entries(extra || {})) {
      const hkl = hk.toLowerCase();
      if (allowedResourceHeaders.has(hkl) && safeHdrToken(hk) && safeHdrToken(hv) && hkl !== 'referrer-policy' && hkl !== 'x-content-type-options') {
        headers[hk] = hv;
      }
    }
    if (applyPolicy) {
      headers['Content-Security-Policy'] = csp;
      headers['Connection-Allowlist'] = '(response-origin)';
      headers['Referrer-Policy'] = 'no-referrer';
      headers['X-Content-Type-Options'] = 'nosniff';
      headers['X-DNS-Prefetch-Control'] = 'off';
    }
    res.writeHead(status, headers);
    res.end(body);
  };

  const logReq = (req, status) => {
    if (opts.verbose) process.stderr.write(`[preview] ${req.method} ${req.url} -> ${status}\n`);
  };

  const checkHostHeader = (req) => {
    if (!isLoopback) return true;
    const hostHdr = String(req.headers.host || '').trim();
    if (!hostHdr) return false;
    try {
      const u = new URL(`http://${hostHdr}`);
      const hn = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
      return loopbackHosts.has(hn);
    } catch {
      return false;
    }
  };

  const checkPostOriginAndCt = (req) => {
    const origin = String(req.headers.origin || '').trim();
    if (origin) {
      try {
        const u = new URL(origin);
        const hn = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
        if (u.protocol !== 'http:' || !loopbackHosts.has(hn)) {
          return { ok: false, status: 403, body: '{"ok":false,"error":"cross-origin POST rejected"}' };
        }
        const op = u.port ? Number(u.port) : 80;
        if (op !== boundPort) {
          return { ok: false, status: 403, body: '{"ok":false,"error":"cross-origin POST port mismatch"}' };
        }
      } catch {
        return { ok: false, status: 403, body: '{"ok":false,"error":"invalid Origin header"}' };
      }
    }
    const ct = String(req.headers['content-type'] || '').split(';', 1)[0].trim().toLowerCase();
    if (ct && ct !== 'application/json') {
      return { ok: false, status: 415, body: '{"ok":false,"error":"Content-Type must be application/json"}' };
    }
    return { ok: true };
  };

  const server = http.createServer(async (req, res) => {
    res.on('finish', () => logReq(req, res.statusCode));
    try {
      if (!checkHostHeader(req)) {
        return sendBytes(res, 403, Buffer.from('{"ok":false,"error":"forbidden Host header"}'), 'application/json', {}, false);
      }
      let parsed;
      try {
        parsed = new URL(req.url || '/', 'http://127.0.0.1');
      } catch {
        return sendBytes(res, 400, Buffer.from('{"ok":false,"error":"invalid request URL"}'), 'application/json', {}, false);
      }
      const rpath = parsed.pathname;

      if (req.method === 'GET') {
        if (rpath === '/__preview/status') {
          return sendBytes(res, 200, Buffer.from(JSON.stringify({ ok: true, dir: tileDir, locked: lockedMode, events_count: events.length, clients: sseClients.size })), 'application/json', {}, false);
        }
        if (rpath === '/__preview/events') {
          return sendBytes(res, 200, Buffer.from(JSON.stringify(events)), 'application/json', {}, false);
        }
        if (rpath === '/__preview/stream') {
          res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
          res.write(': connected\n\n');
          sseClients.add(res);
          const pingTimer = setInterval(() => {
            try {
              res.write(': ping\n\n');
            } catch {
              clearInterval(pingTimer);
              sseClients.delete(res);
            }
          }, 15000);
          req.on('close', () => {
            clearInterval(pingTimer);
            sseClients.delete(res);
          });
          return;
        }
        if (rpath === '/.well-known/web-tiles/data.js') return sendBytes(res, 200, dataJs, 'text/javascript; charset=utf-8');
        if (rpath === '/.well-known/web-tiles/size.js') return sendBytes(res, 200, sizeJs, 'text/javascript; charset=utf-8');
        if (rpath === '/.well-known/web-tiles/link.js') return sendBytes(res, 200, linkJs, 'text/javascript; charset=utf-8');
        if (rpath.toLowerCase().startsWith(RESERVED_PREFIX_LOWER + '/')) {
          return sendBytes(res, 404, Buffer.from('Unknown web-tiles protocol module'), 'text/plain; charset=utf-8');
        }
        if (lockedMode && parsed.search) {
          return sendBytes(res, 400, Buffer.from('query strings are disabled in locked preview mode'), 'text/plain; charset=utf-8');
        }
        let fresh = initial;
        try {
          fresh = loadTileDirectory(tileDir, { allowGit: true });
        } catch {
          // fallback to initial
        }
        const lf = fresh.files.find((f) => f.resourcePath === rpath);
        if (!lf) return sendBytes(res, 404, Buffer.from(`Not found in tile: ${rpath}`), 'text/plain; charset=utf-8');
        return sendBytes(res, 200, lf.data, lf.contentType, lf.headers);
      }

      if (req.method === 'POST') {
        const oc = checkPostOriginAndCt(req);
        if (!oc.ok) return sendBytes(res, oc.status, Buffer.from(oc.body), 'application/json', {}, false);
        if (req.headers['transfer-encoding']) {
          return sendBytes(res, 411, Buffer.from('{"ok":false,"error":"Transfer-Encoding not supported"}'), 'application/json', {}, false);
        }
        let rawBody;
        try {
          rawBody = await readBody(req);
        } catch (err) {
          return sendBytes(res, err.status || 400, Buffer.from(JSON.stringify({ ok: false, error: err.message })), 'application/json', {}, false);
        }
        let body;
        try {
          body = rawBody ? JSON.parse(rawBody) : {};
        } catch {
          return sendBytes(res, 400, Buffer.from('{"ok":false,"error":"invalid JSON body"}'), 'application/json', {}, false);
        }
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          return sendBytes(res, 400, Buffer.from('{"ok":false,"error":"JSON body must be an object"}'), 'application/json', {}, false);
        }
        if (rpath === '/__preview/ready') {
          recordEvent({ protocol: 'data', kind: 'ready' });
          const replies = mockProc ? await mockProc.call({ event: 'ready' }) : evalMockData(mockDataCfg, 'ready');
          if (!body.direct) {
            for (const r of replies) broadcast(r);
          }
          return sendBytes(res, 200, Buffer.from(JSON.stringify({ ok: true, pushed: replies.length, replies })), 'application/json', {}, false);
        }
        if (rpath === '/__preview/data') {
          const payload = body.payload;
          recordEvent({ protocol: 'data', kind: 'data', payload });
          const replies = mockProc ? await mockProc.call({ event: 'data', payload }) : evalMockData(mockDataCfg, 'data', payload);
          return sendBytes(res, 200, Buffer.from(JSON.stringify({ ok: true, replies })), 'application/json', {}, false);
        }
        if (rpath === '/__preview/send') {
          const payload = 'payload' in body ? body.payload : body;
          recordEvent({ protocol: 'host', kind: 'send', payload });
          broadcast(payload);
          return sendBytes(res, 200, Buffer.from('{"ok":true}'), 'application/json', {}, false);
        }
        if (rpath === '/__preview/event') {
          recordEvent(body);
          return sendBytes(res, 200, Buffer.from('{"ok":true}'), 'application/json', {}, false);
        }
        if (rpath === '/__preview/clear') {
          events.length = 0;
          return sendBytes(res, 200, Buffer.from('{"ok":true}'), 'application/json', {}, false);
        }
      }
      return sendBytes(res, 404, Buffer.from('{"ok":false,"error":"not found"}'), 'application/json', {}, false);
    } catch (err) {
      if (!res.headersSent) {
        sendBytes(res, 500, Buffer.from(JSON.stringify({ ok: false, error: err?.message || 'internal error' })), 'application/json', {}, false);
      } else {
        res.end();
      }
    }
  });

  await new Promise((resolve) => server.listen(opts.port, opts.host, resolve));
  const addr = server.address();
  boundPort = addr.port;
  const hostUrl = addr.address.includes(':') ? `[${addr.address}]` : addr.address;
  const url = `http://${hostUrl}:${addr.port}/`;
  const info = { ok: true, url, port: addr.port, dir: tileDir, locked: lockedMode, protocols: ['data.js', 'size.js', 'link.js'] };
  console.log(opts.json ? JSON.stringify(info) : `Previewing ${tileDir} at ${url} (locked=${lockedMode})`);

  const shutdown = () => {
    for (const res of sseClients) res.end();
    if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
    server.close(() => {
      if (mockProc) mockProc.close();
      process.exit(0);
    });
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

// ============================================================================
// Argument Parsing & Entrypoint
// ============================================================================

const HELP_TEXT = `usage: tile-kit <command> [options]

Zero-dependency DASL Web Tiles CLI (Node 18+ stdlib only).

commands:
  init <dir>                Scaffold a new DASL Web Tile directory
  validate <dir>            Validate a tile directory (--profile dasl|locked, --rules <json>)
  pack <dir> -o <out.tile>  Validate and pack a deterministic .tile CARv1 archive
  inspect <in.tile>         Verify CID checksums and summarize a .tile archive
  unpack <in.tile> -o <dir> Verify and extract a .tile archive into a source directory
  icon <out.png>            Generate a raster PNG icon using pure stdlib zlib
  preview <dir>             Serve a tile locally with DASL CSP and mock protocol modules

Run 'tile-kit <command> --help' for subcommand options.
`;

const SUBCOMMAND_HELP = {
  init: `usage: tile-kit init <dir> [options]

Scaffold a new DASL Web Tile directory.

options:
  --name NAME            Tile display name (default: My Tile)
  --description TEXT     Short tile description
  --theme-color HEX      Manifest theme_color (#RGB or #RRGGBB)
  --bg-color HEX         Manifest background_color (#RGB or #RRGGBB)
  --icon-text TEXT       Optional 1-3 character ASCII icon label
  --template DIR         Copy starter files from a custom template directory
  --force                Allow scaffolding into a non-empty directory
  --json                 Emit JSON output`,
  validate: `usage: tile-kit validate <dir> [options]

Validate a tile directory against DASL or locked-view rules.

options:
  --profile dasl|locked  Validation profile (default: dasl)
  --rules FILE           Optional JSON rules file
  --strict               Treat warnings as errors
  --max-total BYTES      Override max total resource bytes (per-path in locked, unique in dasl)
  --max-asset BYTES      Override max single resource bytes
  --max-resources N      Override max resource count
  --json                 Emit JSON output`,
  pack: `usage: tile-kit pack <dir> -o <out.tile> [options]

Validate and pack a tile directory into a deterministic .tile CARv1 file.

options:
  -o, --output, --out F  Output .tile file path (required)
  --profile dasl|locked  Validation profile (default: dasl)
  --rules FILE           Optional JSON rules file
  --strict               Treat warnings as errors before packing
  --force                Allow packing a directory containing .git
  --max-total BYTES      Override max total resource bytes (per-path in locked, unique in dasl)
  --max-asset BYTES      Override max single resource bytes
  --max-resources N      Override max resource count
  --json                 Emit JSON output`,
  inspect: `usage: tile-kit inspect <in.tile> [options]

Verify CID checksums and inspect a .tile CARv1 archive.

options:
  --verify               Verify all block CIDs (always verified)
  --json                 Emit JSON output`,
  unpack: `usage: tile-kit unpack <in.tile> -o <dir> [options]

Verify and extract a .tile archive into a source directory.

options:
  -o, --output, --out D  Destination directory (required)
  --force                Allow extracting into a non-empty directory
  --json                 Emit JSON output`,
  icon: `usage: tile-kit icon <out.png> [options]

Generate a raster PNG icon using pure stdlib zlib.

options:
  --text TEXT            Optional 1-3 character ASCII label
  --bg HEX               Background hex color (default: #1D4ED8)
  --fg HEX               Foreground hex color (default: #FFFFFF)
  --size PX              Square dimension in px (32..1024, default: 128)
  --shape grid|circle    Geometric motif when --text is omitted (default: grid)
  --json                 Emit JSON output`,
  preview: `usage: tile-kit preview <dir> [options] [-- <handler args>]

Run a localhost DASL Web Tile mock host with protocol modules.

options:
  --host HOST            Bind address (default: 127.0.0.1)
  --port PORT            Port to bind (0 selects an ephemeral port)
  --strict, --locked     Enforce locked-view CSP and disallow query strings
  --promise-reply        Also resolve sendData() Promise (test settle-once clients)
  --allow-links          Mock tp-link openLink() as { opened: true }
  --mock-data FILE       JSON fixture file for tp-data on_ready/responses
  --mock-handler SCRIPT  NDJSON subprocess script for dynamic tp-data replies
  --verbose              Log HTTP requests to stderr
  --json                 Emit startup info as a single JSON line`,
};

const COMMAND_FLAGS = {
  init: {
    value: new Set(['--name', '--description', '--theme-color', '--bg-color', '--icon-text', '--template']),
    bool: new Set(['--force', '--json']),
  },
  validate: {
    value: new Set(['--profile', '--rules', '--max-total', '--max-asset', '--max-resources']),
    bool: new Set(['--strict', '--json']),
  },
  pack: {
    value: new Set(['-o', '--output', '--out', '--profile', '--rules', '--max-total', '--max-asset', '--max-resources']),
    bool: new Set(['--strict', '--force', '--json']),
  },
  inspect: {
    value: new Set([]),
    bool: new Set(['--verify', '--json']),
  },
  unpack: {
    value: new Set(['-o', '--output', '--out']),
    bool: new Set(['--force', '--json']),
  },
  icon: {
    value: new Set(['--text', '--bg', '--fg', '--size', '--shape']),
    bool: new Set(['--json']),
  },
  preview: {
    value: new Set(['--host', '--port', '--mock-data', '--mock-handler']),
    bool: new Set(['--strict', '--locked', '--promise-reply', '--allow-links', '--verbose', '--json']),
  },
};

function parseCli(rawArgv) {
  let handlerArgs = [];
  const sep = rawArgv.indexOf('--');
  const argv = sep >= 0 ? rawArgv.slice(0, sep) : rawArgv;
  if (sep >= 0) handlerArgs = rawArgv.slice(sep + 1);

  if (!argv.length || argv[0] === '-h' || argv[0] === '--help') {
    console.log(HELP_TEXT);
    process.exit(0);
  }
  const cmd = argv[0];
  const rest = argv.slice(1);
  if (!Object.hasOwn(COMMAND_FLAGS, cmd)) {
    throw new TileKitError('invalid_args', `unknown command '${cmd}'`);
  }
  if (rest.includes('-h') || rest.includes('--help')) {
    console.log(SUBCOMMAND_HELP[cmd]);
    process.exit(0);
  }

  const pos = [];
  const flags = {};
  const { value: valueFlags, bool: boolFlags } = COMMAND_FLAGS[cmd];
  const setOutputFlag = (val) => {
    flags['--output'] = val;
  };
  for (let i = 0; i < rest.length; i++) {
    let tok = rest[i];
    let inlineVal = null;
    if (tok.startsWith('--') && tok.includes('=')) {
      const eq = tok.indexOf('=');
      inlineVal = tok.slice(eq + 1);
      tok = tok.slice(0, eq);
    }
    if (valueFlags.has(tok)) {
      let val = inlineVal;
      if (val === null) {
        if (i + 1 >= rest.length) throw new TileKitError('invalid_args', `missing value for ${tok}`);
        val = rest[++i];
      }
      if (tok === '-o' || tok === '--out' || tok === '--output') setOutputFlag(val);
      else flags[tok] = val;
    } else if (boolFlags.has(tok)) {
      if (inlineVal !== null) throw new TileKitError('invalid_args', `flag ${tok} does not take a value`);
      flags[tok] = true;
    } else if (tok.startsWith('-')) {
      throw new TileKitError('invalid_args', `unrecognized argument for ${cmd}: ${tok}`);
    } else {
      pos.push(tok);
    }
  }
  return { cmd, pos, flags, handlerArgs };
}

function parseIntFlag(val, name) {
  if (val === undefined) return null;
  if (!/^-?\d+$/.test(String(val).trim())) {
    throw new TileKitError('invalid_args', `${name} must be an integer (got '${val}')`);
  }
  const n = Number(val);
  if (!Number.isSafeInteger(n)) throw new TileKitError('invalid_args', `${name} out of integer range`);
  return n;
}

function emit(payload, asJson) {
  if (asJson) {
    console.log(JSON.stringify(payload, null, 2));
    return;
  }
  if (!payload.ok) {
    if (payload.error) console.error(`ERROR: ${payload.error}`);
    for (const err of payload.errors || []) {
      const loc = err.path ? ` [${err.path}]` : '';
      console.error(`  ERROR (${err.code})${loc}: ${err.message}`);
    }
    for (const warn of payload.warnings || []) {
      const loc = warn.path ? ` [${warn.path}]` : '';
      console.error(`  WARN  (${warn.code})${loc}: ${warn.message}`);
    }
    return;
  }
  for (const [k, v] of Object.entries(payload)) {
    if (['ok', 'errors', 'warnings', 'left_out', 'resources', 'manifest'].includes(k)) continue;
    console.log(`${k}: ${typeof v === 'object' ? JSON.stringify(v) : v}`);
  }
  if (payload.resources) {
    console.log('resources:');
    for (const r of payload.resources) console.log(`  ${r.path} (${r.bytes} B, ${r.content_type}) ${r.cid}`);
  }
  for (const warn of payload.warnings || []) {
    const loc = warn.path ? ` [${warn.path}]` : '';
    console.log(`  WARN (${warn.code})${loc}: ${warn.message}`);
  }
}

async function main() {
  const rawArgs = process.argv.slice(2);
  let asJson = rawArgs.includes('--json');
  try {
    const { cmd, pos, flags, handlerArgs } = parseCli(rawArgs);
    asJson = Boolean(flags['--json']);
    let result;
    if (cmd === 'init') {
      if (!pos[0]) throw new TileKitError('invalid_args', 'init requires <dir>');
      result = cmdInit({
        dir: pos[0],
        name: flags['--name'] || 'My Tile',
        description: flags['--description'] || null,
        themeColor: flags['--theme-color'] || null,
        bgColor: flags['--bg-color'] || null,
        iconText: flags['--icon-text'] || null,
        template: flags['--template'] || null,
        force: Boolean(flags['--force']),
      });
    } else if (cmd === 'validate') {
      if (!pos[0]) throw new TileKitError('invalid_args', 'validate requires <dir>');
      result = cmdValidate({
        dir: pos[0],
        profile: flags['--profile'] || 'dasl',
        rules: flags['--rules'] || null,
        strict: Boolean(flags['--strict']),
        maxTotal: parseIntFlag(flags['--max-total'], '--max-total'),
        maxAsset: parseIntFlag(flags['--max-asset'], '--max-asset'),
        maxResources: parseIntFlag(flags['--max-resources'], '--max-resources'),
      });
    } else if (cmd === 'pack') {
      const output = flags['--output'];
      if (!pos[0] || !output) throw new TileKitError('invalid_args', 'pack requires <dir> and -o <out.tile>');
      result = cmdPack({
        dir: pos[0],
        output,
        profile: flags['--profile'] || 'dasl',
        rules: flags['--rules'] || null,
        strict: Boolean(flags['--strict']),
        force: Boolean(flags['--force']),
        maxTotal: parseIntFlag(flags['--max-total'], '--max-total'),
        maxAsset: parseIntFlag(flags['--max-asset'], '--max-asset'),
        maxResources: parseIntFlag(flags['--max-resources'], '--max-resources'),
      });
    } else if (cmd === 'inspect') {
      if (!pos[0]) throw new TileKitError('invalid_args', 'inspect requires <in.tile>');
      result = cmdInspect({ tile: pos[0] });
    } else if (cmd === 'unpack') {
      const output = flags['--output'];
      if (!pos[0] || !output) throw new TileKitError('invalid_args', 'unpack requires <in.tile> and -o <dir>');
      result = cmdUnpack({ tile: pos[0], output, force: Boolean(flags['--force']) });
    } else if (cmd === 'icon') {
      if (!pos[0]) throw new TileKitError('invalid_args', 'icon requires <out.png>');
      const shape = flags['--shape'] || 'grid';
      if (shape !== 'grid' && shape !== 'circle') {
        throw new TileKitError('invalid_args', `--shape must be 'grid' or 'circle' (got '${shape}')`);
      }
      result = cmdIcon({
        output: pos[0],
        text: flags['--text'] || null,
        bg: flags['--bg'] || '#1D4ED8',
        fg: flags['--fg'] || '#FFFFFF',
        size: flags['--size'] !== undefined ? parseIntFlag(flags['--size'], '--size') : 128,
        shape,
      });
    } else if (cmd === 'preview') {
      if (!pos[0]) throw new TileKitError('invalid_args', 'preview requires <dir>');
      await cmdPreview({
        dir: pos[0],
        host: flags['--host'] || '127.0.0.1',
        port: flags['--port'] !== undefined ? parseIntFlag(flags['--port'], '--port') : 0,
        strict: Boolean(flags['--strict']),
        locked: Boolean(flags['--locked']),
        promiseReply: Boolean(flags['--promise-reply']),
        allowLinks: Boolean(flags['--allow-links']),
        mockData: flags['--mock-data'] || null,
        mockHandler: flags['--mock-handler'] || null,
        handlerArgs,
        verbose: Boolean(flags['--verbose']),
        json: asJson,
      });
      return;
    } else {
      throw new TileKitError('invalid_args', `unknown command '${cmd}'`);
    }
    emit(result, asJson);
    process.exit(result.ok ? 0 : 1);
  } catch (err) {
    if (err instanceof TileKitError) {
      const payload = { ok: false, error: err.message, code: err.code };
      if (err.resourcePath) payload.path = err.resourcePath;
      emit(payload, asJson);
      process.exit(err.code === 'invalid_args' ? 2 : 1);
    }
    console.error(err);
    process.exit(1);
  }
}

main();
