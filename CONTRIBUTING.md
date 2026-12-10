# Contributing to web-tiles-skill

Thank you for contributing to `web-tiles-skill`.

## Standards

- Keep `web-tiles-skill` generic to open DASL Web Tiles standards. Host-specific behavior belongs in separate add-on skills using `--template`, `--rules`, and `--mock-handler`.
- Maintain zero external runtime dependencies in `skills/web-tiles/scripts/tile-kit.py`, `skills/web-tiles/scripts/tile-kit.mjs`, and `scripts/build-dist.py`.
- Keep `tile-kit.py`, `tile-kit.mjs`, `--help` text, and `skills/web-tiles/SKILL.md` in sync.
- Run `make ci` before opening a pull request and confirm all Python and Node tests pass offline.
- Use only synthetic fixtures in tests. Never include real personal data, credentials, or secrets.

## License and DCO

Contributions are submitted under the same license as this repository (MIT, inbound = outbound).

Sign off your commits with the Developer Certificate of Origin (`git commit -s`), certifying that you have the right to submit the work under the repository license.

## Local setup

```bash
make install
make format
make ci
```

See [AGENTS.md](AGENTS.md) for architecture invariants and coding conventions.
