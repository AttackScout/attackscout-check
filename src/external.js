'use strict';
// Keyless mode: what a stranger sees of a domain, with plain public requests.
// One DNS lookup per record, one TLS handshake, a few GET requests, one per
// second at most and per host name. No account, no crawling, no intrusion.
// Known sensitive files are looked for only when the person running the action
// declares that the site is theirs (ownSite).
const dns = require('node:dns').promises;
const tls = require('node:tls');
const { version } = require('../package.json');
const { parseRobots } = require('./robots');
const { redirectTarget } = require('./redirect');

const UA = `attackscout-external-check/${version} (+https://github.com/AttackScout/attackscout-check)`;
const GAP_MS = 1000; // one request per second and per host name
const MAX_REDIRECTS = 5;
const TEXT_BYTES = 4096; // security.txt
const ROBOTS_BYTES = 500 * 1024; // robots.txt: the minimum RFC 9309 asks to parse

// Sensitive files: the first bytes must prove the leak, so a soft 404 page never counts.
// bytes: read at most. A .env often starts with a long comment.
const SENSITIVE = [
  { path: '/.git/HEAD', bytes: 512, id: 'git_head_exposed', proof: (b) => /^ref: refs\/|^[0-9a-f]{40}\s*$/.test(b.trim()) },
  { path: '/.git/config', bytes: 512, id: 'git_config_exposed', proof: (b) => /^\s*\[core\]/m.test(b) && !/<html/i.test(b) },
  { path: '/.env', bytes: 4096, id: 'env_file_exposed', proof: (b) => !/<(html|body|!doctype)/i.test(b) && /^[A-Z][A-Z0-9_]{2,}=/m.test(b) },
];

async function timed(promise, ms) {
  let t;
  try {
    return await Promise.race([promise, new Promise((_, rej) => { t = setTimeout(() => rej(new Error('timeout')), ms); })]);
  } finally { clearTimeout(t); }
}

async function txt(resolveTxt, name, ms) {
  try {
    return (await timed(resolveTxt(name), ms)).map((parts) => parts.join(''));
  } catch (e) {
    if (e && (e.code === 'ENODATA' || e.code === 'ENOTFOUND')) return [];
    return null; // unknown: DNS error or timeout
  }
}

function tlsProbe(host, ms) {
  return new Promise((resolve) => {
    const sock = tls.connect({ host, port: 443, servername: host, rejectUnauthorized: false, timeout: ms });
    const done = (v) => { sock.destroy(); resolve(v); };
    sock.once('secureConnect', () => {
      const cert = sock.getPeerCertificate();
      done({
        ok: true,
        protocol: sock.getProtocol(),
        authorized: sock.authorized,
        authError: sock.authorizationError ? String(sock.authorizationError) : '',
        validTo: cert && cert.valid_to ? new Date(cert.valid_to).toISOString() : '',
      });
    });
    sock.once('timeout', () => done({ ok: false, error: 'timeout' }));
    sock.once('error', (e) => done({ ok: false, error: e.code || e.message }));
  });
}

// One request per GAP_MS and per host name, from start to start.
function pacer(gapMs) {
  const last = new Map();
  return async (host) => {
    for (;;) {
      const wait = (last.has(host) ? last.get(host) + gapMs : 0) - performance.now();
      if (wait <= 0) break;
      await new Promise((r) => { setTimeout(r, Math.ceil(wait)); });
    }
    last.set(host, performance.now());
  };
}

// Reads at most max bytes, then closes the connection: the rest is never read.
async function firstBytes(res, max) {
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks = [];
  let size = 0;
  while (size < max) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    size += value.length;
  }
  await reader.cancel().catch(() => {});
  return Buffer.concat(chunks).subarray(0, max).toString('utf8');
}

// read: bytes of the body to read (0: none). partial: ask for these bytes only.
async function get(web, url, { read = 0, partial = false, follow = false } = {}) {
  try {
    for (let hop = 0; ; hop++) {
      await web.pace(new URL(url).hostname);
      const left = web.deadline - performance.now();
      if (left <= 0) throw new Error('timeout');
      const headers = { 'User-Agent': UA };
      if (partial) headers.Range = `bytes=0-${read - 1}`;
      const res = await web.fetchImpl(url, { method: 'GET', redirect: 'manual', headers, signal: AbortSignal.timeout(Math.ceil(Math.min(web.timeoutMs, left))) });
      const location = res.status >= 300 && res.status < 400 ? res.headers.get('location') : '';
      const wanted = read > 0 && (res.status === 200 || res.status === 206);
      const body = wanted ? await firstBytes(res, read) : '';
      if (!wanted && res.body) await res.body.cancel().catch(() => {});
      if (!follow || !location) return { ok: true, status: res.status, url, headers: res.headers, body };
      if (hop >= MAX_REDIRECTS) throw new Error('too many redirects');
      url = await redirectTarget(location, url, web);
    }
  } catch (e) {
    // kind: refused (a redirect we do not follow), timeout, or failed (cut, loop).
    const timeout = e.name === 'TimeoutError' || e.message === 'timeout';
    return { ok: false, error: timeout ? 'timeout' : e.message, kind: e.kind || (timeout ? 'timeout' : 'failed') };
  }
}

const blocked = (r) => !r.ok || r.status === 429 || r.status >= 500 || Boolean(r.headers.get('cf-mitigated'));
// The page itself: not an error, not a block page, not a bot challenge.
const answers = (r) => Boolean(r) && !blocked(r) && r.status >= 200 && r.status < 300;
const isPage = (body) => /^\s*(<!--[^]*?-->\s*)*<(!doctype html|html|head|body)\b/i.test(body);

// present, absent or unknown. The bytes read are dropped here: never returned, shown or kept.
// absent needs a proof too: a clear "not found", a refusal from a site that answers
// otherwise, or an HTML page. Anything else (redirect, unrecognised content) is unknown.
function fileState(r, proof, homeAnswers) {
  if (blocked(r)) return 'unknown';
  if (r.status === 200 || r.status === 206) {
    if (proof(r.body)) return 'present';
    return isPage(r.body) ? 'absent' : 'unknown';
  }
  if (r.status === 404 || r.status === 410) return 'absent';
  return r.status === 403 && homeAnswers ? 'absent' : 'unknown';
}

async function sensitiveFiles(web, base, home) {
  const homeAnswers = answers(home);
  const robots = await get(web, `${base}/robots.txt`, { read: ROBOTS_BYTES, follow: true });
  // RFC 9309: no robots.txt (4xx), everything is allowed. Unreachable or in error,
  // nothing is requested, and the files are "unknown": robots.txt did not refuse them.
  const readable = !blocked(robots) && (robots.status < 300 || robots.status >= 400);
  const allowed = readable ? parseRobots(robots.body) : null;
  const files = [];
  for (const { path, id, bytes, proof } of SENSITIVE) {
    let state = 'unknown';
    if (allowed && !allowed(path)) state = 'robots';
    else if (allowed) state = fileState(await get(web, base + path, { read: bytes, partial: true }), proof, homeAnswers);
    files.push({ path, id, state });
  }
  return files;
}

// Collects raw observations. Every dependency can be replaced in tests.
async function observe(domain, {
  fetchImpl = fetch, resolveTxt = dns.resolveTxt, probeTls = tlsProbe,
  lookup = (host) => dns.lookup(host, { all: true }),
  timeoutMs = 15000, totalMs = 90000, gapMs = GAP_MS, ownSite = false,
} = {}) {
  const base = `https://${domain}`;
  // Mail is sent from example.com, not from www.example.com.
  const mailDomain = domain.replace(/^www\./, '');
  const web = { site: domain, lookup: (host) => timed(lookup(host), timeoutMs), fetchImpl, timeoutMs, deadline: performance.now() + totalMs, pace: pacer(gapMs) };
  const pages = async () => {
    const home = await get(web, `${base}/`, { follow: true });
    const plain = await get(web, `http://${domain}/`);
    const secTxt = await get(web, `${base}/.well-known/security.txt`, { read: TEXT_BYTES, follow: true });
    // files: null when nobody declared the site as theirs, nothing was looked for.
    const files = ownSite ? await sensitiveFiles(web, base, home) : null;
    return { home, plain, secTxt, files };
  };
  const [tlsInfo, dmarc, spf, seen] = await Promise.all([
    probeTls(domain, timeoutMs),
    txt(resolveTxt, `_dmarc.${mailDomain}`, timeoutMs),
    txt(resolveTxt, mailDomain, timeoutMs),
    pages(),
  ]);
  // The home page is served by another name of the site: that is the one to check.
  const served = seen.home.ok ? new URL(seen.home.url).hostname : domain;
  return { domain, mailDomain, movedTo: served === domain ? '' : served, tls: tlsInfo, dmarc, spf, ...seen };
}

function finding(id, family, severity, title, fix) {
  return { id, family, severity, title, fix };
}

// Turns observations into failed checks. Pure function.
function analyze(o, now = new Date()) {
  const out = [];
  const t = o.tls || {};
  if (!t.ok) {
    out.push(finding('https_unreachable', 'tls', 'critical', `No HTTPS on port 443 (${t.error || 'unknown error'})`, 'Serve the site over HTTPS with a valid certificate.'));
  } else {
    if (!t.authorized) out.push(finding('certificate_invalid', 'tls', 'critical', `Certificate not trusted (${t.authError || 'invalid'})`, 'Install a certificate from a public CA that covers this name, with its full chain.'));
    if (t.validTo) {
      const days = Math.floor((new Date(t.validTo) - now) / 86400000);
      if (days < 0) out.push(finding('certificate_expired', 'tls', 'critical', `Certificate expired on ${t.validTo.slice(0, 10)}`, 'Renew the certificate now.'));
      else if (days < 7) out.push(finding('certificate_expires_soon', 'tls', 'critical', `Certificate expires in ${days} day(s)`, 'Renew the certificate and check that automatic renewal works.'));
      else if (days < 21) out.push(finding('certificate_expires_soon', 'tls', 'medium', `Certificate expires in ${days} days`, 'Check that automatic renewal works.'));
    }
    if (t.protocol && !/^TLSv1\.[23]$/.test(t.protocol)) out.push(finding('tls_outdated', 'tls', 'high', `Negotiated protocol is ${t.protocol}`, 'Enable TLS 1.2 and 1.3, disable older versions.'));
    else if (t.protocol === 'TLSv1.2') out.push(finding('tls13_missing', 'tls', 'low', 'TLS 1.3 not negotiated', 'Enable TLS 1.3 on the server or CDN.'));
  }

  const home = o.home || { ok: false, error: 'error', kind: 'failed' };
  if (answers(home)) {
    const h = home.headers;
    const hsts = h.get('strict-transport-security') || '';
    const maxAge = Number((hsts.match(/max-age=(\d+)/i) || [])[1] || 0);
    if (!hsts) out.push(finding('hsts_missing', 'headers', 'high', 'No Strict-Transport-Security header', 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains'));
    else if (maxAge < 15552000) out.push(finding('hsts_short', 'headers', 'low', `HSTS max-age is ${maxAge} s (under 180 days)`, 'Raise max-age to at least 15552000 (180 days).'));
    const csp = h.get('content-security-policy') || '';
    if (!csp) out.push(finding('csp_missing', 'headers', 'medium', 'No Content-Security-Policy header', 'Start with a Content-Security-Policy in report-only mode, then enforce it.'));
    if (!/nosniff/i.test(h.get('x-content-type-options') || '')) out.push(finding('nosniff_missing', 'headers', 'low', 'No X-Content-Type-Options: nosniff', 'Add X-Content-Type-Options: nosniff'));
    if (!h.get('x-frame-options') && !/frame-ancestors/i.test(csp)) out.push(finding('clickjacking_unprotected', 'headers', 'medium', 'No X-Frame-Options and no CSP frame-ancestors', "Add Content-Security-Policy: frame-ancestors 'self'"));
    if (!h.get('referrer-policy')) out.push(finding('referrer_policy_missing', 'headers', 'low', 'No Referrer-Policy header', 'Add Referrer-Policy: strict-origin-when-cross-origin'));
  } else if (home.kind === 'failed' && t.ok && t.authorized) {
    out.push(finding('homepage_unreachable', 'headers', 'high', `Home page did not answer over HTTPS (${home.error})`, 'Check that the site answers on https:// and does not redirect in a loop.'));
  } else {
    out.push(finding('headers_unknown', 'headers', 'info', `Security headers: no home page to read over HTTPS (${home.ok ? `answer ${home.status}` : home.error})`,
      home.kind === 'refused' ? 'Name the domain that serves the pages.' : 'Check that the site answers on https:// and does not block this runner.'));
  }

  const p = o.plain;
  if (p && (p.ok ? blocked(p) : p.kind === 'timeout')) {
    out.push(finding('http_redirect_unknown', 'headers', 'info', `Redirect from http:// to https://: no usable answer (${p.error || p.status})`, 'Retry later.'));
  } else if (p && p.ok) {
    const loc = p.headers.get('location') || '';
    if (!(p.status >= 300 && p.status < 400 && /^https:\/\//i.test(loc))) out.push(finding('http_not_redirected', 'headers', 'medium', `http:// answers ${p.status} without redirecting to https://`, 'Redirect all http:// requests to https:// with a 301.'));
  }

  if (o.dmarc === null) {
    out.push(finding('dmarc_unknown', 'email', 'info', 'DMARC lookup failed (DNS error)', 'Retry later.'));
  } else {
    const rec = (o.dmarc || []).find((r) => /^v=DMARC1/i.test(r.trim()));
    if (!rec) out.push(finding('dmarc_missing', 'email', 'high', 'No DMARC record: anyone can send email as this domain', `Publish a TXT record at _dmarc.${o.mailDomain || o.domain}: v=DMARC1; p=none; rua=mailto:you@${o.mailDomain || o.domain} then move to p=reject.`));
    else {
      const pol = ((rec.match(/(?:^|;)\s*p\s*=\s*(\w+)/i) || [])[1] || '').toLowerCase();
      if (pol === 'none' || !pol) out.push(finding('dmarc_not_enforced', 'email', 'medium', 'DMARC policy is p=none (monitoring only)', 'Move to p=quarantine, then p=reject, once reports are clean.'));
    }
  }
  if (o.spf === null) out.push(finding('spf_unknown', 'email', 'info', 'SPF lookup failed (DNS error)', 'Retry later.'));
  if (Array.isArray(o.spf) && !o.spf.some((r) => /^v=spf1/i.test(r.trim()))) out.push(finding('spf_missing', 'email', 'medium', 'No SPF record', 'Publish a TXT record: v=spf1 -all if the domain sends no email, otherwise list your senders.'));

  const s = o.secTxt;
  if (s && (blocked(s) || (s.status === 403 && !answers(home)))) out.push(finding('security_txt_unknown', 'disclosure', 'info', `security.txt: no usable answer (${s.error || s.status})`, 'Retry later.'));
  else if (!(s && s.ok && s.status === 200 && /^contact:/im.test(s.body) && !/<html/i.test(s.body))) out.push(finding('security_txt_missing', 'disclosure', 'low', 'No /.well-known/security.txt with a Contact field', 'Publish security.txt (RFC 9116) with Contact and Expires.'));

  for (const f of o.files || []) {
    if (f.state === 'present') out.push(finding(f.id, 'exposure', 'critical', `${f.path} is publicly readable`, `First remove ${f.path} from the web root or block it in the web server. Then change every secret it contained, purge the cache and read the access logs.`));
  }
  return out;
}

module.exports = { observe, analyze, tlsProbe, SENSITIVE, UA };
