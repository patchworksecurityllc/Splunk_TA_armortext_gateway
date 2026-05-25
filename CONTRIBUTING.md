# Contributing to ArmorText Gateway for Splunk

Thank you for your interest in contributing! This document covers the development
workflow, coding standards, and how to submit changes.

## Development Setup

### Prerequisites

- Python 3.9+
- Docker and Docker Compose
- [Splunk Add-on UCC Generator](https://github.com/splunk/addonfactory-ucc-generator) — the `ucc-gen` CLI comes from PyPI package `splunk-add-on-ucc-framework` (see [quickstart](https://github.com/splunk/addonfactory-ucc-generator/blob/develop/docs/quickstart.md)). Run **`make venv` once** from the repo root: `make build`, `make package`, `make test`, and related targets **source `.venv/bin/activate` in each recipe**, so `ucc-gen` and `pip` use the venv Python (avoids Debian **PEP 668** / `externally-managed-environment` on system Python).

### Quick Start

```bash
# Clone the repo
git clone https://github.com/patchworksecurityllc/Splunk_TA_armortext_gateway.git
cd Splunk_TA_armortext_gateway

# One-time: local .venv with UCC + dev tools (Make recipes auto-activate it)
make venv

# Optional: install the same deps yourself, then keep using make (still uses .venv)
# pip install -e ".[dev]"

# Run unit tests
make test

# Build the Splunk add-on
make build

# Start the dev environment
cp .env.example .env
# Edit .env with your credentials
make dev
```

### Dev Environment

`make dev` launches a Docker Compose stack with:

- **Splunk Enterprise** (standalone) at http://localhost:8000
- **ArmorText Gateway** container (optional; `docker compose ... --profile gateway`)

The Splunk container mounts **`output/Splunk_TA_armortext_gateway`** (read-only), the
full UCC build output. Run `make build` before `make dev` so that directory
exists. Re-run `make build` after changing Python or `globalConfig.json` so
Splunk picks up updates.

**Gateway only** (Splunk elsewhere): `make gateway-up` uses
`docker/docker-compose.gateway.yml` and publishes the API on the host (default
`https://localhost:3443`). `make gateway-down` stops that stack.

## Code Style

- Python code follows [ruff](https://docs.astral.sh/ruff/) defaults
- Run `ruff check .` and `ruff format --check .` before committing
- Pre-commit hooks enforce this automatically: `pre-commit install`

## Testing

### Unit Tests

```bash
pytest tests/ -m "not integration"
```

Unit tests mock all external dependencies (HTTP, Splunk SDK). They must pass
without any credentials or network access.

### Integration Tests

```bash
# Requires AT_GW_USER and AT_GW_PASSWORD in .env or environment
pytest tests/ -m integration
```

Integration tests hit the live ArmorText API. They are skipped in CI by default.

### Coverage

We enforce a minimum coverage threshold. Check locally with:

```bash
pytest tests/ -m "not integration" --cov=package/bin --cov-report=term-missing
```

## Submitting Changes

1. Fork the repository
2. Create a feature branch from `main`
3. Make your changes with tests
4. Ensure `make lint test build` passes
5. Open a pull request with a clear description

### Commit Messages

Use conventional-style messages:

- `feat: add retry logic to ArmorText client`
- `fix: handle empty conversation list response`
- `docs: update installation guide`
- `ci: add container image scanning`

### Pull Request Checklist

- [ ] Tests added/updated for the change
- [ ] `ruff check` and `ruff format` pass
- [ ] UCC build succeeds (`make build`)
- [ ] No secrets or org-specific data in the diff
- [ ] Documentation updated if needed

## UCC Build

The Splunk add-on is built with the UCC framework:

```bash
ucc-gen build --source package --config globalConfig.json
```

The output goes to `output/Splunk_TA_armortext_gateway/`. Do not commit the output
directory -- CI builds it fresh on every run.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting.

If you discover a potential credential leak in any PR, please flag it
immediately and do not approve the PR.

## Contributor License Agreement (CLA)

This project does not currently require a formal CLA. By submitting a pull
request, you agree that your contributions will be licensed under the
Apache License 2.0.

If your organization requires a CLA for open-source contributions, please
contact the maintainers before submitting.

## License

By contributing, you agree that your contributions will be licensed under the
Apache License 2.0.
