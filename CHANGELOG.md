# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Every release has its own section: the CI refuses a version tag without one
(`scripts/check-changelog.sh`).

## [Unreleased]

## [1.0.0] - 2026-11-20

### Added

- First stable release: runs an AttackScout external-exposure check on a domain from a GitHub Actions workflow.
- Fails the job when findings reach a configurable severity threshold.
- Public data only: no account on the target, no intrusion.
- Example workflow in `examples/basic.yml`.

[Unreleased]: https://github.com/AttackScout/attackscout-check/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/AttackScout/attackscout-check/releases/tag/v1.0.0
