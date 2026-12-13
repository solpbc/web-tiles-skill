// SPDX-License-Identifier: MIT
// Copyright (c) 2026 sol pbc

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const JS_CLI = path.join(REPO_ROOT, 'skills', 'web-tiles', 'scripts', 'tile-kit.mjs');
const STARTER_DIR = path.join(REPO_ROOT, 'skills', 'web-tiles', 'assets', 'starter');

function runJs(args) {
  try {
    const stdout = execFileSync('node', [JS_CLI, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { status: 0, stdout, stderr: '' };
  } catch (err) {
    return {
      status: err.status ?? 1,
      stdout: err.stdout?.toString('utf8') ?? '',
      stderr: err.stderr?.toString('utf8') ?? '',
    };
  }
}

test('init, validate, pack, inspect, and unpack round-trip in Node CLI', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tile-kit-node-'));
  try {
    const dir = path.join(tmp, 'sample');
    const tileFile = path.join(tmp, 'sample.tile');
    const unpackDir = path.join(tmp, 'unpacked');
    const repackFile = path.join(tmp, 'repack.tile');

    const initRes = runJs(['init', dir, '--name', 'Node Sample', '--description', 'Node CLI test', '--json']);
    assert.equal(initRes.status, 0, initRes.stderr);
    assert.equal(JSON.parse(initRes.stdout).ok, true);

    const valRes = runJs(['validate', dir, '--profile', 'locked', '--strict', '--json']);
    assert.equal(valRes.status, 0, valRes.stderr);
    const valJson = JSON.parse(valRes.stdout);
    assert.equal(valJson.ok, true);
    assert.equal(valJson.stats.resource_count, 4);

    const packRes = runJs(['pack', dir, '--out', tileFile, '--profile', 'locked', '--strict', '--json']);
    assert.equal(packRes.status, 0, packRes.stderr);
    const packJson = JSON.parse(packRes.stdout);
    assert.equal(packJson.ok, true);
    assert.match(packJson.manifest_cid, /^bafyrei[a-z2-7]+$/);

    const inspRes = runJs(['inspect', tileFile, '--verify', '--json']);
    assert.equal(inspRes.status, 0, inspRes.stderr);
    const inspJson = JSON.parse(inspRes.stdout);
    assert.equal(inspJson.ok, true);
    assert.equal(inspJson.manifest_cid, packJson.manifest_cid);

    const unpRes = runJs(['unpack', tileFile, '--out', unpackDir, '--json']);
    assert.equal(unpRes.status, 0, unpRes.stderr);

    const repRes = runJs(['pack', unpackDir, '--out', repackFile, '--profile', 'locked', '--strict', '--json']);
    assert.equal(repRes.status, 0, repRes.stderr);
    assert.deepEqual(fs.readFileSync(tileFile), fs.readFileSync(repackFile));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Node CLI rejects locked violations and corrupted CAR blocks', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tile-kit-neg-'));
  try {
    const dir = path.join(tmp, 'bad');
    fs.cpSync(STARTER_DIR, dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'app.js'), 'localStorage.setItem("k", "v"); WebAssembly.validate(new Uint8Array(4));\n');

    const valRes = runJs(['validate', dir, '--profile', 'locked', '--json']);
    assert.notEqual(valRes.status, 0);
    const codes = new Set(JSON.parse(valRes.stdout).errors.map((e) => e.code));
    assert.ok(codes.has('ephemeral_storage'));
    assert.ok(codes.has('wasm_forbidden'));

    const goodTile = path.join(tmp, 'good.tile');
    const packRes = runJs(['pack', STARTER_DIR, '--out', goodTile, '--profile', 'locked', '--json']);
    assert.equal(packRes.status, 0, packRes.stderr);

    const bytes = fs.readFileSync(goodTile);
    bytes[bytes.length - 1] ^= 0x01;
    const badTile = path.join(tmp, 'bad.tile');
    fs.writeFileSync(badTile, bytes);
    const inspRes = runJs(['inspect', badTile, '--verify', '--json']);
    assert.notEqual(inspRes.status, 0);
    assert.equal(JSON.parse(inspRes.stdout).ok, false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Node CLI icon generator emits valid PNG dimensions', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tile-kit-icon-'));
  try {
    const iconPath = path.join(tmp, 'out.png');
    const res = runJs(['icon', iconPath, '--size', '64', '--bg', '#0F172A', '--fg', '#38BDF8', '--json']);
    assert.equal(res.status, 0, res.stderr);
    const buf = fs.readFileSync(iconPath);
    assert.deepEqual(buf.subarray(0, 8), Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
    assert.equal(buf.readUInt32BE(16), 64);
    assert.equal(buf.readUInt32BE(20), 64);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Node CLI enforces locked 128/1MiB/4MiB per-path caps and ASCII paths including via --rules', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tile-kit-locked-'));
  try {
    const dir = path.join(tmp, 'tile');
    fs.cpSync(STARTER_DIR, dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'bad name.txt'), 'space\n');
    const rulesFile = path.join(tmp, 'locked.json');
    fs.writeFileSync(rulesFile, JSON.stringify({ profile: 'locked' }));

    const badPath = runJs(['validate', dir, '--rules', rulesFile, '--json']);
    assert.notEqual(badPath.status, 0);
    assert.ok(JSON.parse(badPath.stdout).errors.some((e) => e.code === 'invalid_path'));

    fs.unlinkSync(path.join(dir, 'bad name.txt'));
    const chunk = Buffer.alloc(1024 * 1024, 0x61);
    for (let i = 0; i < 4; i++) fs.writeFileSync(path.join(dir, `dup${i}.bin`), chunk);
    const rep = runJs(['validate', dir, '--rules', rulesFile, '--json']);
    assert.notEqual(rep.status, 0);
    const repJson = JSON.parse(rep.stdout);
    assert.ok(repJson.errors.some((e) => e.code === 'package_too_large'));
    assert.ok(repJson.stats.total_bytes > 4 * 1024 * 1024);
    assert.ok(repJson.stats.total_unique_bytes < 2 * 1024 * 1024);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
