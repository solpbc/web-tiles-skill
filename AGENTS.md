# AGENTS.md

Guidance for coding agents and human contributors working in `web-tiles-skill`.

## Purpose and scope

This repository provides a generic, open [Agent Skill](https://agentskills.io) and zero-dependency toolkit (`tile-kit.py` and `tile-kit.mjs`) for authoring DASL Web Tiles (`.tile` CARv1 archives and MASL source directories).

Keep this repository strictly generic:

- No host-specific, product-specific, or proprietary protocols belong here.
- Domain-specific skills extend `tile-kit` via `--template`, `--profile`, `--rules`, `--mock-data`, and `--mock-handler` rather than baking domain logic into this repo.

## Engineering principles

- **Zero runtime dependencies.** `skills/web-tiles/scripts/tile-kit.py`, `skills/web-tiles/scripts/tile-kit.mjs`, and `scripts/build-dist.py` use Python 3.10+ and Node 18+ standard libraries only. Never add third-party runtime imports, vendored packages, or lockfiles.
- **Twin CLI parity.** `tile-kit.py` and `tile-kit.mjs` must expose identical subcommands, flags, exit codes, JSON schemas, validation rule IDs, and bit-exact `.tile` CARv1 output. Any behavioral change must update Python, Node, `--help`, `skills/web-tiles/SKILL.md`, and tests in the same commit.
- **Canonical wire format.** `.tile` archives use inline-header CARv1 (`version: 1`, `roots: []` in the MASL DRISL header map), RFC 8949 / DAG-CBOR map key ordering by `(utf8_byte_length, utf8_bytes)`, CIDv1 raw (`0x55`) SHA-256 (`0x12`, 32 bytes) links wrapped in CBOR Tag 42 with a leading `0x00` multibase prefix, and deduplicated raw blocks. Verify round-trip parity when touching codec code.
- **Fail loud.** Never swallow parse errors, bad CIDs, truncated blocks, or invalid manifests. Emit clear rule IDs and file paths on failure.
- **Verify before claiming.** Run `make ci` before committing or reporting work done. Tests must run fully offline without network access or real OS signals outside managed child processes.
- **Keep it small and clean (YAGNI).** Do not add speculative features, compatibility shims, or unused options. Keep every file under `skills/web-tiles/` well below 256 KiB and free of symlinks or nested archives so skill and plugin scanners stay green.
- **Operator-driven releases.** Do not add `.github/workflows/` or automated publishing pipelines. Release archives are built deterministically via `make dist` and published manually by a maintainer.
- **No secrets or real personal data.** Never commit API keys, tokens, credentials, or real people's personal data anywhere in code, fixtures, or tests. Use synthetic data only.

## Repository layout

- `skills/web-tiles/SKILL.md`: Primary Agent Skill specification.
- `skills/web-tiles/scripts/tile-kit.py`: Python CLI.
- `skills/web-tiles/scripts/tile-kit.mjs`: Node CLI twin.
- `skills/web-tiles/references/`: DASL Web Tiles, protocols, and locked-view guides.
- `skills/web-tiles/assets/starter/`: Default starter tile.
- `assets/`: Plugin icon (`128x128`) and logo (`512x512`).
- `.claude-plugin/` and `plugin.json` / `.agents/plugins/`: Claude and Agent Plugins 1.0.0 manifests.
- `scripts/build-dist.py`: Deterministic release ZIP builder.
- `tests/`: Python (`pytest`) and Node (`node --test`) test suites.

## Commands

```bash
make install   # check local toolchains
make format    # format Python scripts and tests with ruff
make test      # run pytest and node --test offline
make ci        # full syntax, lint, format, test, and dist check
make dist      # generate deterministic dist/*.zip + SHA256SUMS.txt
make clean     # remove generated dist/ and caches
```
