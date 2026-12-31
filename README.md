# AttackScout External Check

[![CI](https://github.com/AttackScout/attackscout-check/actions/workflows/ci.yml/badge.svg)](https://github.com/AttackScout/attackscout-check/actions/workflows/ci.yml)

A free GitHub Action that checks, from your CI, what a stranger on the Internet sees of your deployed domain. No account, no API key, no token: plain public requests from the runner.

It fails the job on a critical setting (expired or untrusted certificate, no HTTPS) and writes a job summary with every issue and its fix.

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
      - uses: AttackScout/attackscout-check@v1.2.0
        with:
          domain: example.com
```

No checkout is needed. Run it after your deploy step to catch a regression before your users or an attacker do.

### If the site is yours

Add `i-own-this-site: true` and the action also looks for a public `/.git/HEAD`, `/.git/config` or `/.env`. A file found is a critical issue: it fails the job, unless you set `fail-on-severity: none`.

```yaml
        with:
          domain: example.com
          i-own-this-site: true
```

Each file gets one of four answers:

| Answer | When | Fails the job |
|---|---|---|
| present | Its first bytes prove it | yes |
| absent | 404 or 410, an HTML page, or a 403 while the home page answers normally | no |
| could not be checked | Anything else: no answer in time, server error, 429, bot challenge, redirect, unrecognised content, `robots.txt` in error | **no**: it is not a pass, read the summary |
| not checked (robots.txt) | `robots.txt` disallows the path: it is not requested | **no** |

By setting `i-own-this-site: true`, you declare that the site is yours, or that its owner authorised you in writing to test it. The action cannot verify this: it is your responsibility. Do not set it for a site you only visit, nor for a name that points to a platform run by someone else (hosted shop, helpdesk, site builder). Without it, these files are never requested and the job summary says why: looking for private files without the owner's agreement can be an offence (in France, article 323-1 of the Penal Code; other countries have similar laws).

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
| Exposure, only with `i-own-this-site: true` | `/.git/HEAD`, `/.git/config`, `/.env` publicly readable | critical |

An exposed file only counts when its first bytes prove it (a `ref:` line, a `[core]` section, `KEY=value` lines): a single-page app that answers every path with its HTML is not flagged.

A check that got no usable answer is listed as "could not be checked" and does not fail the job either: no answer in time, block page, 403 or server error on the home page, DNS error, redirect to another site. Security headers are judged only on a home page that answers with a 2xx code. A home page whose connection is cut or that redirects in a loop stays an issue of high severity.

The title of the summary and the log then say, for example, "PASSED, but 2 checks could not be done", and the output `unverified-count` gives the number (the security headers count as one check). To fail the job on them:

```yaml
      - id: check
        uses: AttackScout/attackscout-check@v1.2.0
        with:
          domain: example.com
      - if: steps.check.outputs.unverified-count != '0'
        run: exit 1
```

## Requests made

Each run sends two TXT lookups (`_dmarc` and the domain, without `www`), one TLS handshake, and three `GET` requests: the home page over HTTPS and over HTTP, and `security.txt`. Redirects of the home page and of `security.txt` are followed, five at most, and only within the same site: the domain you name, with or without `www`, and its subdomains. A redirect to another site, an IP address, an internal name or address, a port or a sensitive path is refused, and the check becomes "could not be checked". If `example.fr` redirects to `example.com`, name `example.com`.

With `i-own-this-site: true`, four more `GET` requests: `robots.txt`, then the three file paths. A path that `robots.txt` disallows is not requested, and the summary says so. Redirects on these paths are not followed: if `example.com` redirects to `www.example.com`, name `www.example.com`, otherwise the answer is "could not be checked". The summary and the log tell you: "example.com redirects to www.example.com: set domain to it". The action asks for the first bytes only (`Range` header: 512 for the two `.git` files, 4096 for `/.env`), stops reading there, and keeps only the answer: the content is never printed, stored or sent.

- **Pace:** one request per second at most, per host name. A run takes about 3 seconds, 7 with your own site.
- **Body read:** 4 KB at most for `security.txt`, 500 KB for `robots.txt`; the home page body is not read.
- **Target:** a domain name. IP addresses and ports are refused.
- **User agent:** `attackscout-external-check/<version> (+https://github.com/AttackScout/attackscout-check)`.

### You saw this user agent in your logs

Someone ran this action on your domain, from their own CI: the requests do not come from AttackScout servers, and we do not receive the result. You can block the user agent. The action does not know the AttackScout exclusion list. To stop the file checks, disallow these paths for `attackscout-external-check` in `robots.txt`.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `domain` | required | Domain to check |
| `i-own-this-site` | `false` | `true`: you declare that the site is yours, and the exposed files are checked too. No effect with `api-key` |
| `fail-on-severity` | `critical`, or `none` with `api-key` | `low`, `medium`, `high`, `critical` or `none` |
| `timeout-seconds` | `90` | Overall timeout |
| `api-key` | empty | Optional: run the full AttackScout audit instead (see below) |

Outputs: `mode`, `failed-count`, `worst-severity`, `passed`, without an API key `unverified-count`, and with an API key `grade` and `scan-id`.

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

With a key, `min-grade` (default `C`), `fail-on-partial` and `api-url` apply. Free quotas: 60 requests per hour and 5 audits per day per key, 10 audits per day for the whole account.

## Privacy

No tracker, no telemetry. Without a key, nothing leaves the runner except the requests listed above, to the domain you name and its subdomains if it redirects there. With a key, only the domain name is sent to `https://attackscout.com`.

## Related

- [attackscout-cli](https://github.com/AttackScout/attackscout-cli): the same public view from a terminal.
- [attackscout-agent-action](https://github.com/AttackScout/attackscout-agent-action): scan a server or repository from the inside.

## License

[MIT](LICENSE)
