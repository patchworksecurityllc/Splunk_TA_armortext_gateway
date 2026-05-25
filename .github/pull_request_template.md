<!-- Thanks for the PR! A couple of asks before you submit. -->

## What this changes

<!-- One sentence. The CHANGELOG entry should be a verbose version of this. -->

## Why

<!-- The bug, the feature request, the security issue, or the cleanup
     motivation. Link to the issue (#NNN) if there is one. -->

## How it works

<!-- 3-5 bullets. Code paths touched, new modules, conf changes, UCC
     globalConfig edits, etc. Reviewers skim this first. -->

-
-

## Tests / verification

- [ ] `make test` passes (or you've explained why it can't)
- [ ] `make lint` passes
- [ ] AppInspect green at default + cloud + self-service tags (CI will
      double-check, but mention if you saw FAILUREs locally)
- [ ] New tests cover the new code path (or you've explained why N/A —
      e.g. inline CSS, docs-only)
- [ ] CHANGELOG.md updated under `## [Unreleased]`

## Compatibility / migration notes

<!-- Does this break existing deployments? Need a config migration?
     Bump min Splunk version? Bump python.required? -->

## Screenshots (UI changes only)

<!-- Light AND dark theme — the app supports both. -->

## Checklist

- [ ] Code follows the project style (ruff format + check pass)
- [ ] No production-shaped data in tests (see `no-production-data-in-tests`
      CI guard for the patterns we reject)
- [ ] No secrets, API keys, or hostnames committed
- [ ] PR title is in the form `[fix|feat|chore|docs]: <imperative
      summary>` (the changelog cut script reads these)
