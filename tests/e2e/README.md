# E2E test suite

See `docs/runbooks/e2e-suite.md` for the full runbook. Quick version:

```bash
cp .env.test.example .env.test  # then fill in AT credentials + conversation ID
make test-e2e-doctor
make test-e2e-up                # cold ~8min on WSL
make test-e2e
```

Bring it down with `make test-e2e-down`; nuke volumes with `make test-e2e-reset`.

## Layout

- `conftest.py` — pytest fixtures (auth, session-wipe, --keep-state, autouse doctor)
- `doctor.py` — pre-flight checks (CLI: `python -m tests.e2e.doctor`)
- `helpers/` — REST + KV + audit helpers
- `fixtures/` — mounted into the splunk container (`local/`, `system_local/`, `metadata/`)
- `scripts/` — fixture rendering, one-shot passwd hashing
- `test_e2e_*.py` — the ~23 tests

Total tests: ~23 (3 health + 4 accounts + 4 conversations + 9 ACL matrix + 3 audit).
