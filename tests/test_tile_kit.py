# SPDX-License-Identifier: MIT
# Copyright (c) 2026 sol pbc
"""Comprehensive offline test suite for tile-kit.py, tile-kit.mjs parity, and dist packaging."""

from __future__ import annotations

import hashlib
import http.client
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILL_DIR = REPO_ROOT / "skills" / "web-tiles"
PY_CLI = SKILL_DIR / "scripts" / "tile-kit.py"
JS_CLI = SKILL_DIR / "scripts" / "tile-kit.mjs"
BUILD_DIST = REPO_ROOT / "scripts" / "build-dist.py"
STARTER_DIR = SKILL_DIR / "assets" / "starter"


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


tk = _load_module("tile_kit_mod", PY_CLI)
bd = _load_module("build_dist_mod", BUILD_DIST)


def run_py(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(PY_CLI), *args],
        cwd=cwd,
        text=True,
        capture_output=True,
        check=False,
    )


def run_js(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["node", str(JS_CLI), *args],
        cwd=cwd,
        text=True,
        capture_output=True,
        check=False,
    )


def run_both(*args: str, cwd: Path | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    rp = run_py(*args, "--json", cwd=cwd)
    rj = run_js(*args, "--json", cwd=cwd)
    assert rp.returncode == rj.returncode, (
        f"exit code mismatch for {args}: py={rp.returncode} ({rp.stderr}), "
        f"js={rj.returncode} ({rj.stderr})"
    )
    jp = json.loads(rp.stdout)
    jj = json.loads(rj.stdout)
    return jp, jj


def _error_codes(payload: dict[str, Any]) -> set[str]:
    return {e["code"] for e in payload.get("errors", [])}


def _warn_codes(payload: dict[str, Any]) -> set[str]:
    return {w["code"] for w in payload.get("warnings", [])}


# ---------------------------------------------------------------------------
# 1. DRISL / DAG-CBOR & CIDv1 canonical vectors
# ---------------------------------------------------------------------------


def _atproto_json_to_drisl(value: Any) -> Any:
    if isinstance(value, dict):
        if list(value.keys()) == ["$link"] and isinstance(value["$link"], str):
            return tk.parse_cid_str(value["$link"])
        return {k: _atproto_json_to_drisl(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_atproto_json_to_drisl(v) for v in value]
    return value


def test_drisl_minesweeper_live_golden_cids() -> None:
    """Public ing.dasl.masl Minesweeper record CIDs must reproduce bit-exact."""
    record_json = {
        "$type": "ing.dasl.masl",
        "cid": "bafyreiei43iqqdbyvllk4uwt72k3lippamhgodlnlxuyapttkouvx4umq4",
        "createdAt": "2026-02-05T13:43:51.044Z",
        "tile": {
            "name": "Minesweeper",
            "description": "So much fun you might just explode.",
            "icons": [{"src": "/icon.png"}],
            "screenshots": [{"src": "/banner.png"}],
            "sizing": {"width": 600, "height": 700},
            "resources": {
                "/": {
                    "src": {
                        "ref": {
                            "$link": "bafkreie2grvv6epokcwlxyj3dexqf2hkhuwxop2pg4p7koagzmg3frn4xi"
                        },
                        "size": 424,
                        "$type": "blob",
                        "mimeType": "application/octet-stream",
                    },
                    "content-type": "text/html; charset=utf-8",
                },
                "/icon.png": {
                    "src": {
                        "ref": {
                            "$link": "bafkreieol4z2ojeevtiqkmbr4kqpvrca44ghon6x6d6q2k2e7wzjlv2f2u"
                        },
                        "size": 17913,
                        "$type": "blob",
                        "mimeType": "image/png",
                    },
                    "content-type": "image/png",
                },
                "/script.js": {
                    "src": {
                        "ref": {
                            "$link": "bafkreidlp7lrqz67tyzlcsxaj6w5emgrjfdtuqwivy5dgnbf25lrczq6mq"
                        },
                        "size": 4057,
                        "$type": "blob",
                        "mimeType": "application/octet-stream",
                    },
                    "content-type": "text/javascript; charset=utf-8",
                },
                "/style.css": {
                    "src": {
                        "ref": {
                            "$link": "bafkreiaawqr5g5huk7mhztnyafqva5z7g3xuunmpz5tqqgg6usbkjfbpba"
                        },
                        "size": 798,
                        "$type": "blob",
                        "mimeType": "application/octet-stream",
                    },
                    "content-type": "text/css; charset=us-ascii",
                },
                "/banner.png": {
                    "src": {
                        "ref": {
                            "$link": "bafkreidqapoq4ygijcn4u7xqqvel54ijw2xlnfufrnpzjqnygr3vkq4mde"
                        },
                        "size": 22597,
                        "$type": "blob",
                        "mimeType": "image/png",
                    },
                    "content-type": "image/png",
                },
            },
        },
    }
    record_bytes = tk.encode_drisl(_atproto_json_to_drisl(record_json))
    assert (
        tk.drisl_cid(record_bytes).to_string()
        == "bafyreifgp34h3kkv5mohjovxkhj5di2pii3ldmqc6xdw7spsa2wbstybwi"
    )
    tile_bytes = tk.encode_drisl(_atproto_json_to_drisl(record_json["tile"]))
    assert (
        tk.drisl_cid(tile_bytes).to_string()
        == "bafyreiei43iqqdbyvllk4uwt72k3lippamhgodlnlxuyapttkouvx4umq4"
    )


def test_drisl_key_ordering_and_rejections() -> None:
    # RFC 8949 / DAG-CBOR orders by (len(utf8), utf8): "z" (len 1) MUST come before "aa" (len 2)
    encoded = tk.encode_drisl({"aa": 1, "z": 2, "a": 3, "bb": 4})
    decoded = tk.decode_drisl(encoded)
    assert list(decoded.keys()) == ["a", "z", "aa", "bb"]

    # Negative controls: indefinite array, non-minimal int, forbidden tag, NaN, unsorted keys
    for bad in [
        bytes([0x9F, 0xFF]),  # indefinite array
        bytes([0x18, 0x01]),  # non-minimal uint 1
        bytes([0xC0, 0x60]),  # tag 0 (only tag 42 allowed)
        bytes([0xFB, 0x7F, 0xF8, 0, 0, 0, 0, 0, 0]),  # float64 NaN
        bytes([0xA2, 0x62, 0x61, 0x61, 0x01, 0x61, 0x7A, 0x02]),  # "aa" before "z"
        bytes([0xA2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02]),  # duplicate key "a"
    ]:
        with pytest.raises(tk.TileKitError):
            tk.decode_drisl(bad)


# ---------------------------------------------------------------------------
# 2. Init, pack, inspect, unpack, icon, and Py/Node bit-exact parity
# ---------------------------------------------------------------------------


def test_init_pack_inspect_unpack_bit_exact_parity(tmp_path: Path) -> None:
    py_dir = tmp_path / "py_tile"
    js_dir = tmp_path / "js_tile"

    rp = run_py(
        "init", str(py_dir), "--name", "Parity Tile", "--description", "Test parity", "--json"
    )
    rj = run_js(
        "init", str(js_dir), "--name", "Parity Tile", "--description", "Test parity", "--json"
    )
    assert rp.returncode == 0, rp.stderr
    assert rj.returncode == 0, rj.stderr

    # Validate both dirs with both tools
    vp, vj = run_both("validate", str(py_dir), "--profile", "locked", "--strict")
    assert vp["ok"] is True and vj["ok"] is True
    assert vp["stats"]["resource_count"] == vj["stats"]["resource_count"] == 4
    assert vp["stats"]["manifest_drisl_bytes"] == vj["stats"]["manifest_drisl_bytes"]

    # Pack with both tools and verify bit-identical .tile output
    py_out = tmp_path / "py.tile"
    js_out = tmp_path / "js.tile"
    pp = run_py(
        "pack", str(py_dir), "--out", str(py_out), "--profile", "locked", "--strict", "--json"
    )
    pj = run_js(
        "pack", str(js_dir), "--out", str(js_out), "--profile", "locked", "--strict", "--json"
    )
    assert pp.returncode == 0, pp.stderr
    assert pj.returncode == 0, pj.stderr

    py_bytes = py_out.read_bytes()
    js_bytes = js_out.read_bytes()
    assert py_bytes == js_bytes
    assert json.loads(pp.stdout)["manifest_cid"] == json.loads(pj.stdout)["manifest_cid"]
    assert json.loads(pp.stdout)["sha256"] == hashlib.sha256(py_bytes).hexdigest()

    # Cross-inspect py.tile with js and js.tile with py
    ip, ij = run_both("inspect", str(py_out), "--verify")
    assert ip["ok"] is True and ij["ok"] is True
    assert ip["manifest_cid"] == ij["manifest_cid"]
    assert ip["resources"] == ij["resources"]

    # Unpack with both tools and re-pack to confirm bit-exact round-trip
    unpacked_py = tmp_path / "unpacked_py"
    unpacked_js = tmp_path / "unpacked_js"
    up = run_py("unpack", str(py_out), "--out", str(unpacked_py), "--json")
    uj = run_js("unpack", str(js_out), "--out", str(unpacked_js), "--json")
    assert up.returncode == 0, up.stderr
    assert uj.returncode == 0, uj.stderr

    repack_py = tmp_path / "repack_py.tile"
    repack_js = tmp_path / "repack_js.tile"
    assert (
        run_py("pack", str(unpacked_py), "-o", str(repack_py), "--profile", "locked").returncode
        == 0
    )
    assert (
        run_js("pack", str(unpacked_js), "-o", str(repack_js), "--profile", "locked").returncode
        == 0
    )
    assert repack_py.read_bytes() == py_bytes
    assert repack_js.read_bytes() == py_bytes


def test_corrupted_car_and_deduplicated_blocks(tmp_path: Path) -> None:
    tile_dir = tmp_path / "dedup"
    shutil.copytree(STARTER_DIR, tile_dir)
    # Add two identical files to verify CAR block deduplication
    blob = b"identical-content-for-dedup-test"
    (tile_dir / "copy-a.txt").write_bytes(blob)
    (tile_dir / "copy-b.txt").write_bytes(blob)

    out_py = tmp_path / "dedup-py.tile"
    out_js = tmp_path / "dedup-js.tile"
    p_res = json.loads(run_py("pack", str(tile_dir), "-o", str(out_py), "--json").stdout)
    j_res = json.loads(run_js("pack", str(tile_dir), "-o", str(out_js), "--json").stdout)
    assert p_res["ok"] and j_res["ok"]
    assert out_py.read_bytes() == out_js.read_bytes()
    assert p_res["resource_count"] == 6
    assert p_res["unique_blocks"] == 5  # two identical files share one raw block
    assert j_res["unique_blocks"] == 5

    # Negative control: flip one byte in the payload -> both tools MUST fail CID verification
    corrupt = bytearray(out_py.read_bytes())
    corrupt[-1] ^= 0x01
    corrupt_path = tmp_path / "corrupt.tile"
    corrupt_path.write_bytes(bytes(corrupt))
    ip, ij = run_both("inspect", str(corrupt_path), "--verify")
    assert ip["ok"] is False and ij["ok"] is False


def test_icon_generator_and_init_template(tmp_path: Path) -> None:
    icon_py = tmp_path / "icon-py.png"
    icon_js = tmp_path / "icon-js.png"
    rp = run_py(
        "icon", str(icon_py), "--size", "96", "--bg", "#1D4ED8", "--fg", "#FFFFFF", "--json"
    )
    rj = run_js(
        "icon", str(icon_js), "--size", "96", "--bg", "#1D4ED8", "--fg", "#FFFFFF", "--json"
    )
    assert rp.returncode == 0 and rj.returncode == 0
    # Verify both are valid 96x96 PNGs via tile-kit's raster parser
    info_py = tk.inspect_raster_image(icon_py.read_bytes())
    info_js = tk.inspect_raster_image(icon_js.read_bytes())
    assert info_py == ("image/png", 96, 96)
    assert info_js == ("image/png", 96, 96)

    # Verify init populates title, h1, favicon link, CSS colors, and emits no repo license leak
    p_dir = tmp_path / "wired_py"
    j_dir = tmp_path / "wired_js"
    assert (
        run_py(
            "init",
            str(p_dir),
            "--name",
            "Budget & Notes",
            "--theme-color",
            "#C84B31",
            "--bg-color",
            "#FAF7F2",
        ).returncode
        == 0
    )
    assert (
        run_js(
            "init",
            str(j_dir),
            "--name",
            "Budget & Notes",
            "--theme-color",
            "#C84B31",
            "--bg-color",
            "#FAF7F2",
        ).returncode
        == 0
    )
    for d in (p_dir, j_dir):
        idx_html = (d / "index.html").read_text(encoding="utf-8")
        assert '<link rel="icon" href="/icon.png">' in idx_html
        assert "<title>Budget &amp; Notes</title>" in idx_html
        assert '<h1 id="title">Budget &amp; Notes</h1>' in idx_html
        css_txt = (d / "style.css").read_text(encoding="utf-8")
        assert "--accent: #C84B31;" in css_txt
        assert "--bg: #FAF7F2;" in css_txt
        app_js = (d / "app.js").read_text(encoding="utf-8")
        assert "SPDX-License-Identifier" not in app_js
        assert "sol pbc" not in app_js

    # Anti-aliased circle icon pixel-exact parity between Python and Node
    import zlib

    def _png_pixels(data: bytes) -> bytes:
        pos = 8
        idat = bytearray()
        while pos + 8 <= len(data):
            clen = int.from_bytes(data[pos : pos + 4], "big")
            ctype = data[pos + 4 : pos + 8]
            chunk = data[pos + 8 : pos + 8 + clen]
            if ctype == b"IDAT":
                idat.extend(chunk)
            pos += 12 + clen
        return zlib.decompress(bytes(idat))

    circ_py = tmp_path / "circ-py.png"
    circ_js = tmp_path / "circ-js.png"
    assert run_py("icon", str(circ_py), "--size", "128", "--shape", "circle").returncode == 0
    assert run_js("icon", str(circ_js), "--size", "128", "--shape", "circle").returncode == 0
    assert tk.inspect_raster_image(circ_py.read_bytes()) == ("image/png", 128, 128)
    assert tk.inspect_raster_image(circ_js.read_bytes()) == ("image/png", 128, 128)
    assert _png_pixels(circ_py.read_bytes()) == _png_pixels(circ_js.read_bytes())

    # Custom --template extension seam
    tmpl = tmp_path / "custom-template"
    shutil.copytree(STARTER_DIR, tmpl)
    (tmpl / "custom.txt").write_text("from-template\n", encoding="utf-8")
    dest_py = tmp_path / "from-tmpl-py"
    dest_js = tmp_path / "from-tmpl-js"
    assert run_py("init", str(dest_py), "--template", str(tmpl), "--name", "Custom").returncode == 0
    assert run_js("init", str(dest_js), "--template", str(tmpl), "--name", "Custom").returncode == 0
    assert (dest_py / "custom.txt").read_text() == "from-template\n"
    assert (dest_js / "custom.txt").read_text() == "from-template\n"


# ---------------------------------------------------------------------------
# 3. Positive & negative validation controls (dasl, locked, --rules)
# ---------------------------------------------------------------------------


def _make_tile(tmp_path: Path, name: str = "case") -> Path:
    d = tmp_path / name
    shutil.copytree(STARTER_DIR, d)
    return d


def test_validation_negative_controls_parity(tmp_path: Path) -> None:
    # 1. Missing root index.html
    d = _make_tile(tmp_path, "missing_root")
    (d / "index.html").unlink()
    vp, vj = run_both("validate", str(d))
    assert not vp["ok"] and not vj["ok"]
    assert "missing_root" in _error_codes(vp) and _error_codes(vp) == _error_codes(vj)

    # 2. Invalid JSON manifest
    d = _make_tile(tmp_path, "bad_manifest")
    (d / "manifest.json").write_text("{broken json", encoding="utf-8")
    vp, vj = run_both("validate", str(d))
    assert not vp["ok"] and not vj["ok"]
    assert "invalid_manifest" in _error_codes(vp) and _error_codes(vp) == _error_codes(vj)

    # 3. Missing manifest name
    d = _make_tile(tmp_path, "missing_name")
    m = json.loads((d / "manifest.json").read_text())
    del m["name"]
    (d / "manifest.json").write_text(json.dumps(m))
    vp, vj = run_both("validate", str(d))
    assert "missing_name" in _error_codes(vp) and _error_codes(vp) == _error_codes(vj)

    # 4. SVG icon disallowed in locked profile
    d = _make_tile(tmp_path, "svg_icon")
    (d / "icon.svg").write_text('<svg xmlns="http://www.w3.org/2000/svg"></svg>')
    m = json.loads((d / "manifest.json").read_text())
    m["icons"] = [{"src": "/icon.svg", "sizes": "any", "type": "image/svg+xml"}]
    (d / "manifest.json").write_text(json.dumps(m))
    vp, vj = run_both("validate", str(d), "--profile", "locked")
    assert "non_raster_icon" in _error_codes(vp) and _error_codes(vp) == _error_codes(vj)

    # 5. WASM binary + JS API forbidden in locked, BUT comment mentioning WebAssembly MUST pass!
    d_comment = _make_tile(tmp_path, "wasm_comment_ok")
    (d_comment / "app.js").write_text(
        "// Note: WebAssembly is intentionally not used in this tile.\nconsole.log('ok');\n"
    )
    vp, vj = run_both("validate", str(d_comment), "--profile", "locked", "--strict")
    assert vp["ok"] is True and vj["ok"] is True

    d_wasm = _make_tile(tmp_path, "wasm_real_fail")
    (d_wasm / "app.js").write_text("WebAssembly.instantiate(new Uint8Array(8));\n")
    (d_wasm / "mod.wasm").write_bytes(b"\x00asm\x01\x00\x00\x00")
    vp, vj = run_both("validate", str(d_wasm), "--profile", "locked")
    assert "wasm_forbidden" in _error_codes(vp) and _error_codes(vp) == _error_codes(vj)

    # 6. Storage, Worker, ServiceWorker, remote URL, target=_blank, window.open, query string
    d_bad = _make_tile(tmp_path, "locked_violations")
    (d_bad / "index.html").write_text(
        "<!doctype html><html><head><meta charset='utf-8'><title>Bad</title>"
        "<base href='https://evil.example/'><link rel='stylesheet' href='https://cdn.example/a.css'>"
        "</head><body><a href='/missing.html' target='_blank'>x</a>"
        "<script src='/app.js'></script></body></html>"
    )
    (d_bad / "app.js").write_text(
        "localStorage.setItem('a','1');\n"
        "new Worker('/w.js');\n"
        "navigator.serviceWorker.register('/sw.js');\n"
        "window.open('https://example.com');\n"
        "fetch('/api/data?k=1');\n"
    )
    vp, vj = run_both("validate", str(d_bad), "--profile", "locked")
    errs_p = _error_codes(vp)
    errs_j = _error_codes(vj)
    assert errs_p == errs_j
    for expected in [
        "forbidden_base",
        "remote_url",
        "broken_reference",
        "target_blank",
        "ephemeral_storage",
        "worker_forbidden",
        "service_worker",
        "window_open",
        "query_string_forbidden",
    ]:
        assert expected in errs_p, f"missing {expected} in {errs_p}"

    # 7. .git directory warning on validate, refusal on pack
    d_git = _make_tile(tmp_path, "has_git")
    (d_git / ".git").mkdir()
    (d_git / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    vp, vj = run_both("validate", str(d_git))
    assert "git_directory" in _warn_codes(vp) and _warn_codes(vp) == _warn_codes(vj)
    pp = run_py("pack", str(d_git), "-o", str(tmp_path / "git-py.tile"), "--json")
    pj = run_js("pack", str(d_git), "-o", str(tmp_path / "git-js.tile"), "--json")
    assert pp.returncode != 0 and pj.returncode != 0

    # 8. Custom --rules JSON extension seam (including index.html matching \.html$!)
    d_rules = _make_tile(tmp_path, "custom_rules")
    (d_rules / "index.html").write_text(
        "<!doctype html><html><head><meta charset='utf-8'><title>Rules</title></head>"
        "<body><script>eval('1+1')</script></body></html>",
        encoding="utf-8",
    )
    (d_rules / "app.js").write_text("const secretToken = 'FORBIDDEN_MARKER';\n")
    rules_file = tmp_path / "rules.json"
    rules_file.write_text(
        json.dumps(
            {
                "profile": "locked",
                "limits": {"max_total_bytes": 100},
                "forbid_patterns": [
                    {
                        "id": "no_marker",
                        "pattern": "FORBIDDEN_MARKER",
                        "files": r"\.js$",
                        "message": "marker disallowed",
                    },
                    {
                        "id": "no_eval",
                        "pattern": r"\beval\s*\(",
                        "files": r"\.(?:js|mjs|html)$",
                        "message": "eval disallowed",
                    },
                ],
                "require_patterns": [
                    {
                        "id": "need_banner",
                        "pattern": "REQUIRED_HEADER",
                        "files": r"\.html$",
                        "message": "missing banner",
                    }
                ],
            }
        )
    )
    vp, vj = run_both("validate", str(d_rules), "--rules", str(rules_file))
    assert _error_codes(vp) == _error_codes(vj)
    assert {"package_too_large", "no_marker", "no_eval", "need_banner"}.issubset(_error_codes(vp))

    # 9. Protocol-relative remote URLs rejected in both Python and Node
    d_proto = _make_tile(tmp_path, "proto_rel")
    (d_proto / "index.html").write_text(
        "<!doctype html><html><head><meta charset='utf-8'><title>PR</title>"
        "<script src='//cdn.example/lib.js'></script></head><body></body></html>",
        encoding="utf-8",
    )
    vp, vj = run_both("validate", str(d_proto), "--profile", "locked")
    assert _error_codes(vp) == _error_codes(vj)
    assert "remote_url" in _error_codes(vp)


def test_locked_profile_caps_per_path_totals_ascii_paths_and_rules_defaults(
    tmp_path: Path,
) -> None:
    # 1. Safe ASCII paths enforced in locked profile (including rejecting trailing \n),
    #    while dasl allows broader UTF-8/space/% paths.
    d_paths = _make_tile(tmp_path, "non_ascii_paths")
    (d_paths / "a b.txt").write_text("space\n", encoding="utf-8")
    (d_paths / "caf\u00e9.txt").write_text("utf8\n", encoding="utf-8")
    (d_paths / "%61.txt").write_text("pct\n", encoding="utf-8")
    vp_l, vj_l = run_both("validate", str(d_paths), "--profile", "locked")
    assert vp_l["ok"] is False and vj_l["ok"] is False
    assert _error_codes(vp_l) == _error_codes(vj_l) == {"invalid_path"}
    assert (
        {e["path"] for e in vp_l["errors"]}
        == {e["path"] for e in vj_l["errors"]}
        == {"/a b.txt", "/caf\u00e9.txt", "/%61.txt"}
    )
    vp_d, vj_d = run_both("validate", str(d_paths), "--profile", "dasl")
    assert vp_d["ok"] is True and vj_d["ok"] is True

    # Trailing newline must be rejected in locked mode in both Python and Node.
    d_nl = _make_tile(tmp_path, "trailing_nl")
    (d_nl / "bad\n").write_text("nl\n", encoding="utf-8")
    vp_nl, vj_nl = run_both("validate", str(d_nl), "--profile", "locked")
    assert vp_nl["ok"] is False and vj_nl["ok"] is False
    assert _error_codes(vp_nl) == _error_codes(vj_nl) == {"invalid_path"}
    assert (
        {e["path"] for e in vp_nl["errors"]} == {e["path"] for e in vj_nl["errors"]} == {"/bad\n"}
    )

    # 2. Locked resource count: 128 passes, 129 fails with too_many_resources (dasl allows 129).
    d_cnt = _make_tile(tmp_path, "count_128")
    existing = len(list(d_cnt.iterdir())) - 1  # minus manifest.json
    for i in range(128 - existing):
        (d_cnt / f"f{i}.txt").write_text("x", encoding="utf-8")
    vp_128, vj_128 = run_both("validate", str(d_cnt), "--profile", "locked", "--strict")
    assert vp_128["ok"] is True and vj_128["ok"] is True
    assert vp_128["stats"]["resource_count"] == 128
    assert vj_128["stats"]["resource_count"] == 128

    (d_cnt / "extra.txt").write_text("x", encoding="utf-8")
    vp_129, vj_129 = run_both("validate", str(d_cnt), "--profile", "locked")
    assert vp_129["ok"] is False and vj_129["ok"] is False
    assert _error_codes(vp_129) == _error_codes(vj_129) == {"too_many_resources"}
    vp_129_d, vj_129_d = run_both("validate", str(d_cnt), "--profile", "dasl")
    assert vp_129_d["ok"] is True and vj_129_d["ok"] is True

    # 3. Locked single-asset cap: 1 MiB passes, 1 MiB + 1 B fails with asset_too_large.
    d_asset = _make_tile(tmp_path, "asset_1m")
    (d_asset / "blob.bin").write_bytes(b"a" * (1024 * 1024))
    vp_1m, vj_1m = run_both("validate", str(d_asset), "--profile", "locked", "--strict")
    assert vp_1m["ok"] is True and vj_1m["ok"] is True
    (d_asset / "blob.bin").write_bytes(b"a" * (1024 * 1024 + 1))
    vp_1m_over, vj_1m_over = run_both("validate", str(d_asset), "--profile", "locked")
    assert vp_1m_over["ok"] is False and vj_1m_over["ok"] is False
    assert _error_codes(vp_1m_over) == _error_codes(vj_1m_over) == {"asset_too_large"}

    # 4. Exact 4 MiB per-path boundary (4,194,304 B passes; 4,194,305 B fails) using repeated blobs.
    d_rep = _make_tile(tmp_path, "repeat_exact_4m")
    base_bytes = sum(
        p.stat().st_size for p in d_rep.iterdir() if p.is_file() and p.name != "manifest.json"
    )
    chunk = b"z" * (1024 * 1024)
    for i in range(3):
        (d_rep / f"dup{i}.bin").write_bytes(chunk)
    rem = 4 * 1024 * 1024 - base_bytes - 3 * len(chunk)
    assert 0 < rem <= 1024 * 1024
    (d_rep / "fill.bin").write_bytes(b"f" * rem)
    vp_exact, vj_exact = run_both("validate", str(d_rep), "--profile", "locked", "--strict")
    assert vp_exact["ok"] is True and vj_exact["ok"] is True
    assert vp_exact["stats"]["total_bytes"] == 4 * 1024 * 1024
    assert vp_exact["stats"]["total_unique_bytes"] == 2 * 1024 * 1024
    assert vp_exact["stats"] == vj_exact["stats"]
    out_py = tmp_path / "exact4m-py.tile"
    out_js = tmp_path / "exact4m-js.tile"
    assert (
        run_py("pack", str(d_rep), "-o", str(out_py), "--profile", "locked", "--strict").returncode
        == 0
    )
    assert (
        run_js("pack", str(d_rep), "-o", str(out_js), "--profile", "locked", "--strict").returncode
        == 0
    )
    assert out_py.read_bytes() == out_js.read_bytes()

    # Adding 1 single byte tips per-path total to 4,194,305 B -> package_too_large in validate & pack.
    (d_rep / "fill.bin").write_bytes(b"f" * (rem + 1))
    vp_over, vj_over = run_both("validate", str(d_rep), "--profile", "locked")
    assert vp_over["ok"] is False and vj_over["ok"] is False
    assert _error_codes(vp_over) == _error_codes(vj_over) == {"package_too_large"}
    assert vp_over["stats"]["total_bytes"] == 4 * 1024 * 1024 + 1
    assert vp_over["stats"] == vj_over["stats"]
    assert (
        run_py(
            "pack", str(d_rep), "-o", str(tmp_path / "over-py.tile"), "--profile", "locked"
        ).returncode
        != 0
    )
    assert (
        run_js(
            "pack", str(d_rep), "-o", str(tmp_path / "over-js.tile"), "--profile", "locked"
        ).returncode
        != 0
    )

    # 5. --rules specifying {"profile": "locked"} without CLI --profile activates locked defaults
    #    in both validate and pack, while partial rules.limits overrides supersede only that dimension.
    rules_locked = tmp_path / "rules-locked.json"
    rules_locked.write_text(json.dumps({"profile": "locked"}), encoding="utf-8")
    vp_rl, vj_rl = run_both("validate", str(d_cnt), "--rules", str(rules_locked))
    assert vp_rl["profile"] == "locked" and vj_rl["profile"] == "locked"
    assert _error_codes(vp_rl) == _error_codes(vj_rl) == {"too_many_resources"}
    assert (
        run_py(
            "pack", str(d_asset), "-o", str(tmp_path / "rl-py.tile"), "--rules", str(rules_locked)
        ).returncode
        != 0
    )
    assert (
        run_js(
            "pack", str(d_asset), "-o", str(tmp_path / "rl-js.tile"), "--rules", str(rules_locked)
        ).returncode
        != 0
    )
    # Partial rules.limits override (max_asset_bytes: 2 MiB) lets a 1 MiB + 1 B tile validate AND
    # pack cleanly through cmd_pack's post-validation limit resolution, while keeping locked paths.
    rules_partial = tmp_path / "rules-partial.json"
    rules_partial.write_text(
        json.dumps({"profile": "locked", "limits": {"max_asset_bytes": 2 * 1024 * 1024}}),
        encoding="utf-8",
    )
    vp_part, vj_part = run_both("validate", str(d_asset), "--rules", str(rules_partial))
    assert vp_part["ok"] is True and vj_part["ok"] is True
    p_part_py = tmp_path / "partial-py.tile"
    p_part_js = tmp_path / "partial-js.tile"
    assert (
        run_py("pack", str(d_asset), "-o", str(p_part_py), "--rules", str(rules_partial)).returncode
        == 0
    )
    assert (
        run_js("pack", str(d_asset), "-o", str(p_part_js), "--rules", str(rules_partial)).returncode
        == 0
    )
    assert p_part_py.read_bytes() == p_part_js.read_bytes()
    # The partial asset override still enforces locked 128-resource cap and ASCII paths,
    # while explicit CLI --max-resources 256 overrides locked's 128 cap without loosening ASCII paths.
    vp_part_cnt, vj_part_cnt = run_both("validate", str(d_cnt), "--rules", str(rules_partial))
    assert _error_codes(vp_part_cnt) == _error_codes(vj_part_cnt) == {"too_many_resources"}
    vp_cli_ovr, vj_cli_ovr = run_both(
        "validate", str(d_cnt), "--rules", str(rules_locked), "--max-resources", "256"
    )
    assert vp_cli_ovr["ok"] is True and vj_cli_ovr["ok"] is True
    vp_ovr_p, vj_ovr_p = run_both(
        "validate", str(d_paths), "--rules", str(rules_locked), "--max-resources", "256"
    )
    assert _error_codes(vp_ovr_p) == _error_codes(vj_ovr_p) == {"invalid_path"}


def test_security_hardening_symlinks_escaping_and_unknown_flags(tmp_path: Path) -> None:
    # 1. Unknown and misplaced CLI flags fail loudly with exit 2 in both Python and Node,
    #    and subcommand --help lists subcommand-specific flags in both runtimes.
    tile_dir = _make_tile(tmp_path, "flags_tile")
    assert run_py("validate", str(tile_dir), "--bogus-flag").returncode == 2
    assert run_js("validate", str(tile_dir), "--bogus-flag").returncode == 2
    assert run_py("validate", str(tile_dir), "--allow-links").returncode == 2
    assert run_js("validate", str(tile_dir), "--allow-links").returncode == 2
    assert run_py("preview", str(tile_dir), "--open").returncode == 2
    assert run_js("preview", str(tile_dir), "--open").returncode == 2
    hp = run_py("preview", "--help")
    hj = run_js("preview", "--help")
    assert hp.returncode == 0 and hj.returncode == 0
    assert "--allow-links" in hp.stdout and "--allow-links" in hj.stdout
    assert "--verbose" in hp.stdout and "--verbose" in hj.stdout

    # 2. init rejects nonexistent --template, bad colors, template symlinks, and escapes replacement tokens
    assert (
        run_py("init", str(tmp_path / "m1"), "--template", str(tmp_path / "nope")).returncode != 0
    )
    assert (
        run_js("init", str(tmp_path / "m2"), "--template", str(tmp_path / "nope")).returncode != 0
    )
    assert run_py("init", str(tmp_path / "c1"), "--theme-color", "red;}").returncode != 0
    assert run_js("init", str(tmp_path / "c2"), "--theme-color", "red;}").returncode != 0

    sym_tmpl = tmp_path / "sym_tmpl"
    shutil.copytree(STARTER_DIR, sym_tmpl)
    (sym_tmpl / "evil.txt").symlink_to("/etc/hosts")
    assert run_py("init", str(tmp_path / "s1"), "--template", str(sym_tmpl)).returncode != 0
    assert run_js("init", str(tmp_path / "s2"), "--template", str(sym_tmpl)).returncode != 0

    tricky_name = r"A $& $2 \1 </title><b>x</b>"
    p_esc = tmp_path / "esc_py"
    j_esc = tmp_path / "esc_js"
    assert run_py("init", str(p_esc), "--name", tricky_name).returncode == 0
    assert run_js("init", str(j_esc), "--name", tricky_name).returncode == 0
    for d in (p_esc, j_esc):
        idx = (d / "index.html").read_text(encoding="utf-8")
        assert "<b>x</b>" not in idx
        assert "&lt;/title&gt;&lt;b&gt;x&lt;/b&gt;" in idx

    # 3. unpack --force refuses symlink targets inside destination (both resource and manifest.json)
    tile_path = tmp_path / "safe.tile"
    assert (
        run_py("pack", str(tile_dir), "-o", str(tile_path), "--profile", "locked").returncode == 0
    )

    outside = tmp_path / "outside.txt"
    outside.write_text("DO_NOT_OVERWRITE", encoding="utf-8")
    for label, runner in (("py", run_py), ("js", run_js)):
        u_dir = tmp_path / f"unpack_sym_{label}"
        u_dir.mkdir()
        (u_dir / "manifest.json").symlink_to(outside)
        r = runner("unpack", str(tile_path), "-o", str(u_dir), "--force", "--json")
        assert r.returncode != 0
        assert outside.read_text(encoding="utf-8") == "DO_NOT_OVERWRITE"

        u_dir2 = tmp_path / f"unpack_res_sym_{label}"
        u_dir2.mkdir()
        (u_dir2 / "app.js").symlink_to(outside)
        r2 = runner("unpack", str(tile_path), "-o", str(u_dir2), "--force", "--json")
        assert r2.returncode != 0
        assert outside.read_text(encoding="utf-8") == "DO_NOT_OVERWRITE"


# ---------------------------------------------------------------------------
# 4. Live preview server tests (Python and Node)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("runtime", ["py", "js"])
def test_preview_server_protocols_csp_and_mock_handler(tmp_path: Path, runtime: str) -> None:
    tile_dir = _make_tile(tmp_path, f"preview_{runtime}")
    mf = json.loads((tile_dir / "manifest.json").read_text(encoding="utf-8"))
    mf["sizing"] = {"width": 480, "height": 360, "minWidth": 300, "maxHeight": 900}
    (tile_dir / "manifest.json").write_text(json.dumps(mf, indent=2) + "\n", encoding="utf-8")
    mock_data = tmp_path / "mock.json"
    mock_data.write_text(
        json.dumps({"initial": {"greeting": "hello"}, "replies": {"ping": {"pong": True}}})
    )

    handler_script = tmp_path / "handler.py"
    handler_script.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    print(json.dumps({'reply': {'echo': req.get('payload'), 'handled': True}}), flush=True)\n"
    )

    cmd = ([sys.executable, str(PY_CLI)] if runtime == "py" else ["node", str(JS_CLI)]) + [
        "preview",
        str(tile_dir),
        "--port",
        "0",
        "--strict",
        "--mock-data",
        str(mock_data),
        "--mock-handler",
        str(handler_script),
        "--json",
    ]
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        ready_line = proc.stdout.readline()
        assert ready_line, f"preview did not start ({proc.stderr.read() if proc.stderr else ''})"
        info = json.loads(ready_line)
        assert info["ok"] is True
        assert info["locked"] is True
        base_url = info["url"].rstrip("/")

        # 1. Root page returns locked CSP header
        with urllib.request.urlopen(f"{base_url}/", timeout=5) as resp:
            assert resp.status == 200
            csp = resp.headers.get("Content-Security-Policy", "")
            assert "default-src 'self'" in csp
            assert "connect-src 'self'" in csp

        # 2. Protocol modules are served cleanly and size.js honors manifest limits
        for mod_name in ("data.js", "size.js", "link.js"):
            with urllib.request.urlopen(
                f"{base_url}/.well-known/web-tiles/{mod_name}", timeout=5
            ) as resp:
                assert resp.status == 200
                body = resp.read().decode("utf-8")
                assert "export " in body
                if mod_name == "size.js":
                    assert "minWidth: 300" in body and "maxHeight: 900" in body

        # 2b. Regression: HTTP/1.1 keep-alive back-to-back POSTs (/ready then /event)
        # must NOT corrupt the stream (501 '{}POST') and direct ready must return replies.
        parsed_u = urllib.parse.urlsplit(base_url)
        conn = http.client.HTTPConnection(parsed_u.hostname, parsed_u.port, timeout=5)
        try:
            conn.request(
                "POST",
                "/__preview/ready",
                body=json.dumps({"direct": True}),
                headers={"Content-Type": "application/json", "Connection": "keep-alive"},
            )
            r_ready = conn.getresponse()
            ready_body = json.loads(r_ready.read().decode("utf-8"))
            assert r_ready.status == 200
            assert ready_body["ok"] is True
            assert ready_body["replies"] == [{"echo": None, "handled": True}]

            conn.request(
                "POST",
                "/__preview/event",
                body=json.dumps({"protocol": "size", "kind": "ready"}),
                headers={"Content-Type": "application/json", "Connection": "keep-alive"},
            )
            r_evt = conn.getresponse()
            evt_body = json.loads(r_evt.read().decode("utf-8"))
            assert r_evt.status == 200
            assert evt_body["ok"] is True
        finally:
            conn.close()

        # 3. Mock handler replies via /__preview/data
        req = urllib.request.Request(
            f"{base_url}/__preview/data",
            data=json.dumps({"payload": {"op": "count"}}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            reply = json.loads(resp.read().decode("utf-8"))
            assert reply["ok"] is True
            assert reply["replies"] == [{"echo": {"op": "count"}, "handled": True}]

        # 4. Control endpoints work, /__preview/events returns a JSON array, and DNS-rebinding/CSRF fail closed
        with urllib.request.urlopen(f"{base_url}/__preview/status", timeout=5) as resp:
            status = json.loads(resp.read().decode("utf-8"))
            assert status["ok"] is True

        with urllib.request.urlopen(f"{base_url}/__preview/events", timeout=5) as resp:
            ev_list = json.loads(resp.read().decode("utf-8"))
            assert isinstance(ev_list, list) and len(ev_list) >= 2

        # DNS rebinding Host check -> 403
        conn_rebind = http.client.HTTPConnection(parsed_u.hostname, parsed_u.port, timeout=5)
        try:
            conn_rebind.request("GET", "/__preview/status", headers={"Host": "evil.example:80"})
            assert conn_rebind.getresponse().status == 403
        finally:
            conn_rebind.close()

        # Cross-origin POST -> 403; text/plain POST -> 415; invalid JSON -> 400 (server stays alive)
        conn_csrf = http.client.HTTPConnection(parsed_u.hostname, parsed_u.port, timeout=5)
        try:
            conn_csrf.request(
                "POST",
                "/__preview/data",
                body='{"payload":1}',
                headers={"Content-Type": "application/json", "Origin": "http://evil.example"},
            )
            assert conn_csrf.getresponse().status == 403
        finally:
            conn_csrf.close()

        conn_ct = http.client.HTTPConnection(parsed_u.hostname, parsed_u.port, timeout=5)
        try:
            conn_ct.request(
                "POST",
                "/__preview/data",
                body='{"payload":1}',
                headers={"Content-Type": "text/plain"},
            )
            assert conn_ct.getresponse().status == 415
        finally:
            conn_ct.close()

        conn_bad = http.client.HTTPConnection(parsed_u.hostname, parsed_u.port, timeout=5)
        try:
            conn_bad.request(
                "POST",
                "/__preview/data",
                body="{not valid json",
                headers={"Content-Type": "application/json"},
            )
            assert conn_bad.getresponse().status == 400
        finally:
            conn_bad.close()

        # Server still responds 200 after malformed POST
        with urllib.request.urlopen(f"{base_url}/__preview/status", timeout=5) as resp:
            assert resp.status == 200
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


# ---------------------------------------------------------------------------
# 5. Distribution packaging, determinism, and skill/plugin hygiene
# ---------------------------------------------------------------------------


def test_dist_determinism_and_plugin_hygiene(tmp_path: Path) -> None:
    out1 = tmp_path / "dist1"
    out2 = tmp_path / "dist2"
    r1 = bd.build_dist(REPO_ROOT, out1)
    r2 = bd.build_dist(REPO_ROOT, out2)
    assert r1["artifacts"] and len(r1["artifacts"]) == 3

    for a1, a2 in zip(r1["artifacts"], r2["artifacts"], strict=True):
        assert a1["name"] == a2["name"]
        assert a1["sha256"] == a2["sha256"]
        assert Path(a1["path"]).read_bytes() == Path(a2["path"]).read_bytes()

    # Check contents of each release ZIP
    skill_zip = Path(r1["artifacts"][0]["path"])
    claude_zip = Path(r1["artifacts"][1]["path"])
    agent_zip = Path(r1["artifacts"][2]["path"])

    with zipfile.ZipFile(skill_zip) as zf:
        names = set(zf.namelist())
        assert "web-tiles/SKILL.md" in names
        assert "web-tiles/scripts/tile-kit.py" in names
        assert "web-tiles/scripts/tile-kit.mjs" in names
        assert "web-tiles/LICENSE.txt" in names

    with zipfile.ZipFile(claude_zip) as zf:
        names = set(zf.namelist())
        assert ".claude-plugin/plugin.json" in names
        assert "skills/web-tiles/SKILL.md" in names
        assert "CLAUDE.md" not in names

    with zipfile.ZipFile(agent_zip) as zf:
        names = set(zf.namelist())
        assert "plugin.json" in names
        assert "assets/icon.png" in names
        assert "assets/logo.png" in names
        assert "skills/web-tiles/SKILL.md" in names

    # Skill/plugin hygiene checks across skills/web-tiles/
    assert not (REPO_ROOT / "bin").exists()
    for p in SKILL_DIR.rglob("*"):
        assert not p.is_symlink(), f"symlink not allowed inside skill: {p}"
        if p.is_file():
            assert p.stat().st_size <= 256 * 1024, f"file > 256 KiB: {p}"
            assert p.suffix.lower() not in {".zip", ".tar", ".gz", ".tgz"}

    # Manifest consistency
    plugin_json = json.loads((REPO_ROOT / "plugin.json").read_text())
    claude_json = json.loads((REPO_ROOT / ".claude-plugin" / "plugin.json").read_text())
    assert plugin_json["name"] == claude_json["name"] == "web-tiles"
    assert plugin_json["version"] == claude_json["version"]
    assert plugin_json["license"] == claude_json["license"]
    assert "extensions" in plugin_json and "com.openai" in plugin_json["extensions"]
    for rel_asset in (
        plugin_json["extensions"]["com.openai"]["interface"]["composerIcon"],
        plugin_json["extensions"]["com.openai"]["interface"]["logo"],
    ):
        assert (REPO_ROOT / rel_asset.lstrip("./")).is_file()
        assert os.path.getsize(REPO_ROOT / rel_asset.lstrip("./")) <= 256 * 1024
