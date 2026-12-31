'use strict';
// Keyless mode: what a stranger sees of a domain, with plain public requests.
// One DNS lookup per record, one TLS handshake, a few GET requests, one per
// second at most and per host name. No account, no crawling, no intrusion.
// Known sensitive files are looked for only when the person running the action
// declares that the site is theirs (ownSite).
const dns = require('node:dns').promises;
const net = require('node:net');
const tls = require('node:tls');
const { version } = require('../package.json');
const { parseRobots } = require('./robots');

const UA = `attackscout-external-check/${version} (+https://github.com/AttackScout/attackscout-check)`;
const GAP_MS = 1000; // one request per second and per host name
const MAX_REDIRECTS = 5;
const TEXT_BYTES = 4096; // security.txt, robots.txt
const FILE_BYTES = 512; // sensitive files: just enough to recognise them

// Sensitive files: the first bytes must prove the leak, so a soft 404 page never counts.
const SENSITIVE = [
  { path: '/.git/HEAD', id: 'git_head_exposed', proof: (b) => /^ref: refs\/|^[0-9a-f]{40}\s*$/.test(b.trim()) },
  { path: '/.git/config', id: 'git_config_exposed', proof: (b) => /^\s*\[core\]/m.test(b) && !/<html/i.test(b) },
  { path: '/.env', id: 'env_file_exposed', proof: (b) => !/<(html|body|!doctype)/i.test(b) && /^[A-Z][A-Z0-9_]{2,}=/m.test(b) },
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

// Where a redirect leads, or an error: web addresses by name only, never an IP.
function redirectTarget(location, from) {
  const next = new URL(location, from);
  if (!/^https?:$/.test(next.protocol)) throw new Error('redirect to a non-web address');
  if (net.isIP(next.hostname.replace(/^\[|\]$/g, ''))) throw new Error('redirect to an IP address');
  return next.href;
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
      url = redirectTarget(location, url);
    }
  } catch (e) {
    return { ok: false, error: e.message };
  }
}

// present, absent or unknown. The bytes read are dropped here: never returned, shown or kept.
function fileState(r, proof) {
  if (!r.ok || r.status === 429 || r.status >= 500 || r.headers.get('cf-mitigated')) return 'unknown';
  return (r.status === 200 || r.status === 206) && proof(r.body) ? 'present' : 'absent';
}

async function sensitiveFiles(web, base) {
  const robots = await get(web, `${base}/robots.txt`, { read: TEXT_BYTES, follow: true });
  // RFC 9309: robots.txt missing, everything is allowed; in error, nothing is.
  const allowed = !robots.ok || robots.status >= 500 || robots.status === 429 ? () => false : parseRobots(robots.body);
  const files = [];
  for (const { path, id, proof } of SENSITIVE) {
    const state = allowed(path)
      ? fileState(await get(web, base + path, { read: FILE_BYTES, partial: true }), proof)
      : 'robots';
    files.push({ path, id, state });
  }
  return files;
}

// Collects raw observations. Every dependency can be replaced in tests.
async function observe(domain, {
  fetchImpl = fetch, resolveTxt = dns.resolveTxt, probeTls = tlsProbe,
  timeoutMs = 15000, totalMs = 90000, gapMs = GAP_MS, ownSite = false,
} = {}) {
  const base = `https://${domain}`;
  const web = { fetchImpl, timeoutMs, deadline: performance.now() + totalMs, pace: pacer(gapMs) };
  const pages = async () => {
    const home = await get(web, `${base}/`, { follow: true });
    const plain = await get(web, `http://${domain}/`);
    const secTxt = await get(web, `${base}/.well-known/security.txt`, { read: TEXT_BYTES, follow: true });
    // files: null when nobody declared the site as theirs, nothing was looked for.
    const files = ownSite ? await sensitiveFiles(web, base) : null;
    return { home, plain, secTxt, files };
  };
  const [tlsInfo, dmarc, spf, seen] = await Promise.all([
    probeTls(domain, timeoutMs),
    txt(resolveTxt, `_dmarc.${domain}`, timeoutMs),
    txt(resolveTxt, domain, timeoutMs),
    pages(),
  ]);
  return { domain, tls: tlsInfo, dmarc, spf, ...seen };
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

  const h = o.home && o.home.ok ? o.home.headers : null;
  if (h) {
    const hsts = h.get('strict-transport-security') || '';
    const maxAge = Number((hsts.match(/max-age=(\d+)/i) || [])[1] || 0);
    if (!hsts) out.push(finding('hsts_missing', 'headers', 'high', 'No Strict-Transport-Security header', 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains'));
    else if (maxAge < 15552000) out.push(finding('hsts_short', 'headers', 'low', `HSTS max-age is ${maxAge} s (under 180 days)`, 'Raise max-age to at least 15552000 (180 days).'));
    const csp = h.get('content-security-policy') || '';
    if (!csp) out.push(finding('csp_missing', 'headers', 'medium', 'No Content-Security-Policy header', 'Start with a Content-Security-Policy in report-only mode, then enforce it.'));
    if (!/nosniff/i.test(h.get('x-content-type-options') || '')) out.push(finding('nosniff_missing', 'headers', 'low', 'No X-Content-Type-Options: nosniff', 'Add X-Content-Type-Options: nosniff'));
    if (!h.get('x-frame-options') && !/frame-ancestors/i.test(csp)) out.push(finding('clickjacking_unprotected', 'headers', 'medium', 'No X-Frame-Options and no CSP frame-ancestors', "Add Content-Security-Policy: frame-ancestors 'self'"));
    if (!h.get('referrer-policy')) out.push(finding('referrer_policy_missing', 'headers', 'low', 'No Referrer-Policy header', 'Add Referrer-Policy: strict-origin-when-cross-origin'));
  } else if (t.ok && t.authorized) {
    out.push(finding('homepage_unreachable', 'headers', 'high', `Home page did not answer over HTTPS (${(o.home && o.home.error) || 'error'})`, 'Check that the site answers on https://.'));
  }

  const p = o.plain;
  if (p && p.ok) {
    const loc = p.headers.get('location') || '';
    if (!(p.status >= 300 && p.status < 400 && /^https:\/\//i.test(loc))) out.push(finding('http_not_redirected', 'headers', 'medium', `http:// answers ${p.status} without redirecting to https://`, 'Redirect all http:// requests to https:// with a 301.'));
  }

  if (o.dmarc === null) {
    out.push(finding('dmarc_unknown', 'email', 'info', 'DMARC lookup failed (DNS error)', 'Retry later.'));
  } else {
    const rec = (o.dmarc || []).find((r) => /^v=DMARC1/i.test(r.trim()));
    if (!rec) out.push(finding('dmarc_missing', 'email', 'high', 'No DMARC record: anyone can send email as this domain', `Publish a TXT record at _dmarc.${o.domain}: v=DMARC1; p=none; rua=mailto:you@${o.domain} then move to p=reject.`));
    else {
      const pol = ((rec.match(/(?:^|;)\s*p\s*=\s*(\w+)/i) || [])[1] || '').toLowerCase();
      if (pol === 'none' || !pol) out.push(finding('dmarc_not_enforced', 'email', 'medium', 'DMARC policy is p=none (monitoring only)', 'Move to p=quarantine, then p=reject, once reports are clean.'));
    }
  }
  if (Array.isArray(o.spf) && !o.spf.some((r) => /^v=spf1/i.test(r.trim()))) out.push(finding('spf_missing', 'email', 'medium', 'No SPF record', 'Publish a TXT record: v=spf1 -all if the domain sends no email, otherwise list your senders.'));

  const s = o.secTxt;
  if (!(s && s.ok && s.status === 200 && /^contact:/im.test(s.body) && !/<html/i.test(s.body))) out.push(finding('security_txt_missing', 'disclosure', 'low', 'No /.well-known/security.txt with a Contact field', 'Publish security.txt (RFC 9116) with Contact and Expires.'));

  for (const f of o.files || []) {
    if (f.state === 'present') out.push(finding(f.id, 'exposure', 'critical', `${f.path} is publicly readable`, `Block ${f.path} in the web server and rotate any secret it contains.`));
  }
  return out;
}

module.exports = { observe, analyze, tlsProbe, SENSITIVE, UA };
