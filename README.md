# web-tiles-skill

An [Agent Skill](https://agentskills.io) and zero-dependency toolkit for building, validating, previewing, inspecting, and packing offline [DASL Web Tiles](https://webtil.es/) (`.tile` CARv1 archives and MASL source directories).

Maintained by [sol pbc](https://solpbc.org).

## What is inside

- `skills/web-tiles/SKILL.md`: Agent Skill instructions for authoring compliant DASL Web Tiles.
- `skills/web-tiles/scripts/tile-kit.py`: Zero-dependency Python 3.10+ CLI (`init`, `validate`, `pack`, `inspect`, `unpack`, `icon`, `preview`).
- `skills/web-tiles/scripts/tile-kit.mjs`: Zero-dependency Node 18+ CLI twin with matching commands, flags, JSON schemas, and bit-exact `.tile` output.
- `skills/web-tiles/references/`: Concise specifications for DASL Web Tiles, MASL/DRISL/CARv1 wire format, tile protocols (`tp-data`, `tp-size`, `tp-link`), and locked-view compatibility.
- `skills/web-tiles/assets/starter/`: Minimal offline starter tile ready to scaffold and pack.
- Plugin and marketplace manifests at `.claude-plugin/` and `plugin.json` / `.agents/plugins/marketplace.json`.

## Install

### Agent Skills CLI (Claude Code, Codex, Cursor, Gemini CLI, and others)

```bash
npx skills add solpbc/web-tiles-skill
```

### GitHub CLI (`gh skill`)

```bash
gh skill install solpbc/web-tiles-skill
```

### Claude Code / Claude on the web

From Claude Code:

```bash
claude plugin marketplace add solpbc/web-tiles-skill
claude plugin install web-tiles@solpbc-web-tiles
```

From Claude on the web (`claude.ai/customize/plugins/yours`): choose **Add > Add marketplace** and enter `https://github.com/solpbc/web-tiles-skill`, or upload `web-tiles-skill-v<version>.zip` from [GitHub Releases](https://github.com/solpbc/web-tiles-skill/releases) under **Customize > Skills**.

### Codex / ChatGPT plugins

From Codex:

```bash
codex plugin marketplace add solpbc/web-tiles-skill
codex plugin add web-tiles@solpbc-web-tiles
```

From ChatGPT Work (`chatgpt.com/plugins`): upload `web-tiles-agent-plugin-v<version>.zip` from [GitHub Releases](https://github.com/solpbc/web-tiles-skill/releases).

### Direct clone or copy

Clone the repository and point your agent at `skills/web-tiles/SKILL.md`, or run `tile-kit.py` / `tile-kit.mjs` directly with Python 3.10+ or Node 18+. No `pip install` or `npm install` is required.

## Quick start

```bash
# Scaffold a starter tile
python3 skills/web-tiles/scripts/tile-kit.py init ./my-tile --name "My Tile" --description "Interactive offline tile"

# Validate against default DASL rules or strict locked-view rules
python3 skills/web-tiles/scripts/tile-kit.py validate ./my-tile --profile locked --strict

# Preview locally with mocked tp-data, tp-size, and tp-link bridges
python3 skills/web-tiles/scripts/tile-kit.py preview ./my-tile --strict

# Pack to a deterministic CARv1 .tile archive and verify it
python3 skills/web-tiles/scripts/tile-kit.py pack ./my-tile --out ./my-tile.tile --profile locked --strict
python3 skills/web-tiles/scripts/tile-kit.py inspect ./my-tile.tile --verify
```

Every command works identically with `node skills/web-tiles/scripts/tile-kit.mjs`. Pass `--json` to any command for structured output.

## Extension points for domain skills

Host-specific or domain-specific skills can build on top of `web-tiles` without forking it:

- `init --template <dir>`: Scaffold from a custom starter directory.
- `validate --profile locked` and `pack --profile locked`: Enforce offline-only, no-WASM, no-storage, no-workers, raster-only-icon, no-remote-URL checks for stricter tile hosts.
- `validate --rules <file.json>` and `pack --rules <file.json>`: Supply custom caps (`limits`), default `profile`, `allowed_headers`, icon/description requirements (`require_icon`, `require_icon_purpose`, `require_description`), and regex `forbid_patterns` / `require_patterns`.
- `preview --mock-data <file.json>` and `preview --mock-handler <script> [-- args]`: Mock host-specific `tp-data` requests statically or via a line-delimited JSON subprocess.

## Development and testing

```bash
make install   # verify local Python, Node, ruff, and pytest
make format    # auto-format Python scripts and tests
make test      # run pytest and node --test suites offline
make ci        # syntax checks, lint, format check, all tests, and dist build
make dist      # build deterministic release ZIPs in dist/
make clean     # remove dist/ and caches
```

All tests run completely offline without network access.

## License

Licensed under [MIT](LICENSE). See [CONTRIBUTING.md](CONTRIBUTING.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
