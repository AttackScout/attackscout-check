# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Every release has its own section: the CI refuses a version tag without one
(`scripts/check-changelog.sh`).

## [Unreleased]

## [1.2.0] - 2026-12-31

### Added

- `i-own-this-site` input. Set it to `true` to declare that the site is yours, or that its owner authorised you in writing: the action then looks for a public `/.git/HEAD`, `/.git/config` and `/.env`.
- The job summary says whether these files were checked, why not when they were not, and, for each one, present, absent, could not be checked, or not checked because of `robots.txt`.

### Changed

- **Without `i-own-this-site: true`, the action no longer looks for `.git` and `.env`.** Version 1.1.0 requested them on any domain, with no declaration from the person running it. This was contrary to the AttackScout rules, which reserve these files for a domain whose owner agreed. If you relied on this check for your own site, add the input.
- One request per second at most, per host name. Version 1.1.0 sent its six requests at the same time. A run now takes about 3 seconds, 7 with your own site.
- `robots.txt` is read before the sensitive files, and respected.
- At most five redirects are followed, never to an IP address. IP addresses and ports are refused as `domain`.
- The user agent carries the exact version.

### Fixed

- The README of 1.1.0 said that bodies were read up to 4 KB: they were downloaded in full, then cut. Reading now really stops: 512 bytes for a sensitive file, 4 KB for `security.txt`, nothing for the home page.
- A sensitive file that could not be checked (timeout, server error, bot challenge) was silently counted as not exposed. It is now reported as not checked.
- README: `fail-on-severity` defaults to `none` with an API key, not `critical`.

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

[Unreleased]: https://github.com/AttackScout/attackscout-check/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/AttackScout/attackscout-check/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/AttackScout/attackscout-check/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/AttackScout/attackscout-check/releases/tag/v1.0.0
