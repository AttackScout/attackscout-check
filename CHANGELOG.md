# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Every release has its own section: the CI refuses a version tag without one
(`scripts/check-changelog.sh`).

## [Unreleased]

## [1.1.0] - 2026-12-09

### Added

- Keyless mode, now the default: without `api-key` the action checks from the runner what a stranger sees of the domain (TLS and certificate, security headers, HTTP to HTTPS redirect, DMARC and SPF, `security.txt`, readable `.git` and `.env`), with plain public requests and no account.
- Job summary listing each issue with its fix, and a link to the full audit.
- `mode` output (`external` or `api`).
- CI workflow: lint, unit tests, and a self-check of the action on a real domain.

### Changed

- Renamed to AttackScout External Check; `api-key` is optional and enables the full audit with a grade.
- `fail-on-severity` defaults to `critical` without a key, `none` with a key (unchanged behaviour for existing users).
- Runs on Node.js 24.

## [1.0.0] - 2026-11-20

### Added

- First stable release: runs an AttackScout external-exposure check on a domain from a GitHub Actions workflow.
- Fails the job when findings reach a configurable severity threshold.
- Public data only: no account on the target, no intrusion.
- Example workflow in `examples/basic.yml`.

[Unreleased]: https://github.com/AttackScout/attackscout-check/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/AttackScout/attackscout-check/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/AttackScout/attackscout-check/releases/tag/v1.0.0
