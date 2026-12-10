# AttackScout External Check

[![CI](https://github.com/AttackScout/attackscout-check/actions/workflows/ci.yml/badge.svg)](https://github.com/AttackScout/attackscout-check/actions/workflows/ci.yml)
[![Domain grade by AttackScout](https://attackscout.com/api/v1/grade/attackscout.com.svg)](https://attackscout.com/d/attackscout.com?src=badge&utm_source=github-readme&utm_medium=readme&utm_campaign=attackscout-check)

**See also:** [Pathly](https://pathlyhq.com/?utm_source=github-readme&utm_medium=readme&utm_campaign=attackscout-check), checkout and user-journey monitoring for online shops.

A free GitHub Action that checks, from your CI, what a stranger on the Internet sees of your deployed domain. No account, no API key, no token: plain public requests from the runner.

It fails the job on a critical setting (expired or untrusted certificate, no HTTPS, a readable `.git` or `.env`) and writes a job summary with every issue and its fix.

## Usage

```yaml
name: External check
on:
  push:
    branches: [main]
  schedule:
    - cron: '17 6 * * 1'
jobs:
  external-check:
    runs-on: ubuntu-latest
    steps:
      - uses: AttackScout/attackscout-check@v1.1.0
        with:
          domain: example.com
```

No checkout is needed. Run it after your deploy step to catch a regression before your users or an attacker do.

## What it checks

| Family | Check | Severity when failing |
|---|---|---|
| TLS | HTTPS answers on port 443 | critical |
| TLS | Certificate trusted, not expired, more than 7 days left | critical |
| TLS | Certificate more than 21 days left | medium |
| TLS | TLS 1.2 or 1.3 negotiated / TLS 1.3 available | high / low |
| Headers | `Strict-Transport-Security` present, max-age of 180 days or more | high / low |
| Headers | `Content-Security-Policy` | medium |
| Headers | `X-Frame-Options` or CSP `frame-ancestors` | medium |
| Headers | `X-Content-Type-Options: nosniff`, `Referrer-Policy` | low |
| Headers | `http://` redirects to `https://` | medium |
| Email | DMARC record present / policy stronger than `p=none` | high / medium |
| Email | SPF record | medium |
| Disclosure | `/.well-known/security.txt` with a `Contact` field (RFC 9116) | low |
| Exposure | `/.git/HEAD`, `/.git/config`, `/.env` publicly readable | critical |

An exposed file only counts when its content proves it (a `ref:` line, a `[core]` section, `KEY=value` lines): a single-page app that answers every path with its HTML is not flagged.

## Requests made

Each run sends, to the domain you name only: two TXT lookups (`_dmarc` and the domain), one TLS handshake, and six `GET` requests (home page over HTTPS and HTTP, `security.txt`, three well-known file paths). Bodies are read up to 4 KB. Redirects on the file paths are not followed. User agent: `attackscout-external-check/1.1`.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `domain` | required | Domain to check |
| `fail-on-severity` | `critical` | `low`, `medium`, `high`, `critical` or `none` |
| `timeout-seconds` | `90` | Overall timeout |
| `api-key` | empty | Optional: run the full AttackScout audit instead (see below) |

Outputs: `mode`, `failed-count`, `worst-severity`, `passed`, and with an API key `grade` and `scan-id`.

## Full audit, optional

The job summary links to the [full audit](https://attackscout.com/en?utm_source=github-action&utm_medium=ci&utm_campaign=external-check): grade A to F, deadlines (certificate, domain, end-of-life software), exposed software versions and the explanation of each fix.

To run that audit in CI, create a free API key (no card) at [attackscout.com](https://attackscout.com/espace/cles?utm_source=github-action&utm_medium=ci&utm_campaign=github-action-cle) with scope `scans:write`, store it as the secret `ATTACKSCOUT_API_KEY`, and add:

```yaml
        with:
          domain: example.com
          api-key: ${{ secrets.ATTACKSCOUT_API_KEY }}
          min-grade: C
          fail-on-severity: critical
```

With a key, `min-grade` (default `C`), `fail-on-partial` and `api-url` apply. Free quotas per key: 600 requests per hour, 100 audits per day.

## Privacy

No tracker, no telemetry. Without a key, nothing leaves the runner except the requests listed above, to the domain you name. With a key, only the domain name is sent to `https://attackscout.com`.

## Related

- [attackscout-cli](https://github.com/AttackScout/attackscout-cli): the same public view from a terminal.
- [attackscout-agent-action](https://github.com/AttackScout/attackscout-agent-action): scan a server or repository from the inside.

## License

[MIT](LICENSE)
