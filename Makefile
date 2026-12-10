PYTHON ?= python3
NODE ?= node
RUFF ?= ruff
PYTEST ?= pytest
SKILL_SCRIPTS := skills/web-tiles/scripts/tile-kit.py scripts/build-dist.py tests

.PHONY: install test ci format clean dist validate-plugin

install:
	@command -v $(PYTHON) >/dev/null 2>&1 || { echo "missing $(PYTHON) (Python 3.10+ required)" >&2; exit 1; }
	@command -v $(NODE) >/dev/null 2>&1 || { echo "missing $(NODE) (Node 18+ required)" >&2; exit 1; }
	@$(PYTHON) --version
	@$(NODE) --version
	@command -v $(RUFF) >/dev/null 2>&1 && $(RUFF) --version || echo "note: ruff not found (install ruff for make format / make ci)"
	@command -v $(PYTEST) >/dev/null 2>&1 && $(PYTEST) --version || echo "note: pytest not found (install pytest for make test)"
	@echo "web-tiles-skill runtime has zero external dependencies."

format:
	$(RUFF) format $(SKILL_SCRIPTS)
	$(RUFF) check --fix $(SKILL_SCRIPTS)

test:
	$(PYTEST) -q
	$(NODE) --test tests/tile-kit.test.mjs

dist:
	$(PYTHON) scripts/build-dist.py

validate-plugin:
	@command -v claude >/dev/null 2>&1 || { echo "claude CLI not installed" >&2; exit 1; }
	claude plugin validate --profile directory --strict .

ci:
	$(PYTHON) -m py_compile skills/web-tiles/scripts/tile-kit.py scripts/build-dist.py tests/test_tile_kit.py
	$(NODE) --check skills/web-tiles/scripts/tile-kit.mjs
	$(NODE) --check tests/tile-kit.test.mjs
	$(RUFF) format --check $(SKILL_SCRIPTS)
	$(RUFF) check $(SKILL_SCRIPTS)
	$(PYTEST) -q
	$(NODE) --test tests/tile-kit.test.mjs
	$(PYTHON) scripts/build-dist.py

clean:
	rm -rf dist .pytest_cache .ruff_cache __pycache__ tests/__pycache__ scripts/__pycache__ skills/web-tiles/scripts/__pycache__
