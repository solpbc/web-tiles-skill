#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 sol pbc
"""Build deterministic release archives for web-tiles-skill.

Emits three ZIP bundles plus SHA256SUMS.txt into dist/ (or --out-dir):
  1. web-tiles-skill-v<version>.zip        Standalone Agent Skill (web-tiles/SKILL.md at top)
  2. web-tiles-claude-plugin-v<version>.zip Claude plugin bundle (.claude-plugin/plugin.json)
  3. web-tiles-agent-plugin-v<version>.zip  Agent Plugins 1.0.0 bundle (plugin.json + assets/)

All archives use sorted entries, fixed timestamps, normalized permissions, and
exclude symlinks, tests, caches, and development files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import zipfile
from pathlib import Path

FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)
MAX_READABLE_FILE_BYTES = 256 * 1024
VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$")
SKIP_NAMES = {"__pycache__", ".DS_Store", ".pytest_cache", ".ruff_cache"}
SKIP_SUFFIXES = {".pyc", ".pyo", ".zip", ".tar", ".gz", ".tgz"}


def _is_executable(path: Path) -> bool:
    mode = path.stat().st_mode
    return bool(mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))


def _collect_tree(root: Path, arc_prefix: str) -> list[tuple[Path, str]]:
    if not root.exists():
        raise FileNotFoundError(f"missing required path: {root}")
    entries: list[tuple[Path, str]] = []
    if root.is_symlink():
        raise ValueError(f"refusing to archive symlink: {root}")
    if root.is_file():
        entries.append((root, arc_prefix))
        return entries

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_NAMES)
        for d in dirnames:
            candidate = dp / d
            if candidate.is_symlink():
                raise ValueError(f"refusing to archive symlink directory: {candidate}")
        for fn in sorted(filenames):
            if fn in SKIP_NAMES:
                continue
            src = dp / fn
            if src.is_symlink():
                raise ValueError(f"refusing to archive symlink file: {src}")
            if src.suffix.lower() in SKIP_SUFFIXES:
                continue
            rel = src.relative_to(root).as_posix()
            arc = f"{arc_prefix}/{rel}" if arc_prefix else rel
            entries.append((src, arc))
    return entries


def _write_deterministic_zip(dest: Path, items: list[tuple[Path, str]]) -> str:
    sorted_items = sorted(items, key=lambda pair: pair[1])
    seen: set[str] = set()
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for src, arc in sorted_items:
            if src.is_symlink() or not src.is_file():
                raise ValueError(f"refusing to archive symlink or non-regular file: {src}")
            if arc in seen:
                raise ValueError(f"duplicate archive entry: {arc}")
            seen.add(arc)
            data = src.read_bytes()
            if len(data) > MAX_READABLE_FILE_BYTES:
                raise ValueError(
                    f"archive member {arc} exceeds {MAX_READABLE_FILE_BYTES} bytes ({len(data)})"
                )
            info = zipfile.ZipInfo(filename=arc, date_time=FIXED_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            perm = 0o755 if _is_executable(src) else 0o644
            info.external_attr = ((stat.S_IFREG | perm) & 0xFFFF) << 16
            info.create_system = 3
            zf.writestr(info, data)
    return hashlib.sha256(dest.read_bytes()).hexdigest()


def _read_version(repo_root: Path) -> str:
    plugin_json = json.loads((repo_root / "plugin.json").read_text(encoding="utf-8"))
    claude_json = json.loads(
        (repo_root / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8")
    )
    mkt_json = json.loads(
        (repo_root / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8")
    )
    mkt_plugins = mkt_json.get("plugins")
    if not isinstance(mkt_plugins, list) or not mkt_plugins or not isinstance(mkt_plugins[0], dict):
        raise ValueError("marketplace.json must contain a non-empty plugins list")
    v_plugin = str(plugin_json.get("version", "")).strip()
    v_claude = str(claude_json.get("version", "")).strip()
    v_mkt = str(mkt_json.get("metadata", {}).get("version", "")).strip()
    v_mkt_entry = str(mkt_plugins[0].get("version", "")).strip()
    skill_md = (repo_root / "skills" / "web-tiles" / "SKILL.md").read_text(encoding="utf-8")
    m_skill = re.search(r'^\s*version:\s*"?([^"\n]+)"?\s*$', skill_md, flags=re.M)
    v_skill = m_skill.group(1).strip() if m_skill else ""
    versions = {v_plugin, v_claude, v_mkt, v_mkt_entry, v_skill}
    if len(versions) != 1 or not v_plugin:
        raise ValueError(
            f"manifest version mismatch: plugin={v_plugin!r}, claude={v_claude!r}, "
            f"marketplace={v_mkt!r}, entry={v_mkt_entry!r}, skill={v_skill!r}"
        )
    if not VERSION_RE.match(v_plugin):
        raise ValueError(f"invalid version string: {v_plugin!r}")
    return v_plugin


def build_dist(repo_root: Path, out_dir: Path, version: str | None = None) -> dict[str, object]:
    ver = version or _read_version(repo_root)
    if not VERSION_RE.match(ver):
        raise ValueError(f"invalid version string: {ver!r}")
    skill_dir = repo_root / "skills" / "web-tiles"
    required_meta = [repo_root / "LICENSE", repo_root / "README.md"]
    for req in required_meta:
        if not req.is_file():
            raise FileNotFoundError(f"missing required file: {req}")

    out_dir.mkdir(parents=True, exist_ok=True)
    artifacts: list[dict[str, object]] = []

    # 1. Standalone Agent Skill ZIP (web-tiles/SKILL.md at top level)
    skill_zip = out_dir / f"web-tiles-skill-v{ver}.zip"
    skill_items = _collect_tree(skill_dir, "web-tiles")
    skill_items.append((repo_root / "LICENSE", "web-tiles/LICENSE.txt"))
    skill_sha = _write_deterministic_zip(skill_zip, skill_items)
    artifacts.append(
        {
            "name": skill_zip.name,
            "path": str(skill_zip),
            "bytes": skill_zip.stat().st_size,
            "entries": len(skill_items),
            "sha256": skill_sha,
        }
    )

    # 2. Claude Plugin ZIP (.claude-plugin/plugin.json + assets/logo.png + skills/web-tiles/...)
    claude_zip = out_dir / f"web-tiles-claude-plugin-v{ver}.zip"
    claude_items = [
        (repo_root / ".claude-plugin" / "plugin.json", ".claude-plugin/plugin.json"),
        (repo_root / "assets" / "logo.png", "assets/logo.png"),
        (repo_root / "LICENSE", "LICENSE"),
        (repo_root / "README.md", "README.md"),
    ] + _collect_tree(skill_dir, "skills/web-tiles")
    claude_sha = _write_deterministic_zip(claude_zip, claude_items)
    artifacts.append(
        {
            "name": claude_zip.name,
            "path": str(claude_zip),
            "bytes": claude_zip.stat().st_size,
            "entries": len(claude_items),
            "sha256": claude_sha,
        }
    )

    # 3. Agent Plugins 1.0.0 ZIP (plugin.json + assets/ + skills/web-tiles/...)
    agent_zip = out_dir / f"web-tiles-agent-plugin-v{ver}.zip"
    agent_items = (
        [
            (repo_root / "plugin.json", "plugin.json"),
            (repo_root / "LICENSE", "LICENSE"),
            (repo_root / "README.md", "README.md"),
        ]
        + _collect_tree(repo_root / "assets", "assets")
        + _collect_tree(skill_dir, "skills/web-tiles")
    )
    agent_sha = _write_deterministic_zip(agent_zip, agent_items)
    artifacts.append(
        {
            "name": agent_zip.name,
            "path": str(agent_zip),
            "bytes": agent_zip.stat().st_size,
            "entries": len(agent_items),
            "sha256": agent_sha,
        }
    )

    checksum_lines = [f"{a['sha256']}  {a['name']}" for a in artifacts]
    sums_path = out_dir / "SHA256SUMS.txt"
    sums_path.write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")

    return {
        "version": ver,
        "out_dir": str(out_dir),
        "artifacts": artifacts,
        "checksums": str(sums_path),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build deterministic web-tiles release archives.")
    parser.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parent.parent),
        help="Repository root directory",
    )
    parser.add_argument("--out-dir", default="dist", help="Output directory (default: dist)")
    parser.add_argument("--version", default=None, help="Override version string")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    out_dir = Path(args.out_dir)
    if not out_dir.is_absolute():
        out_dir = repo_root / out_dir

    result = build_dist(repo_root, out_dir, args.version)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"built v{result['version']} release archives in {result['out_dir']}:")
        for item in result["artifacts"]:
            print(f"  {item['name']} ({item['bytes']} bytes, {item['entries']} entries)")
            print(f"    sha256: {item['sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
