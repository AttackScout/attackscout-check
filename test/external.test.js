'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { run } = require('../src/main');
const { analyze } = require('../src/external');
const { AUDIT_URL } = require('../src/links');

const NOW = new Date('2026-12-09T00:00:00Z');
const GOOD_HEADERS = {
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
};

function resp(status, headers = {}, body = '') {
  return { ok: true, status, headers: new Headers(headers), body };
}

function good() {
  return {
    domain: 'example.com',
    tls: { ok: true, protocol: 'TLSv1.3', authorized: true, validTo: '2027-03-01T00:00:00.000Z' },
    home: resp(200, GOOD_HEADERS),
    plain: resp(301, { location: 'https://example.com/' }),
    dmarc: ['v=DMARC1; p=reject; rua=mailto:d@example.com'],
    spf: ['v=spf1 -all'],
    secTxt: resp(200, {}, 'Contact: mailto:security@example.com\nExpires: 2027-12-01T00:00:00Z\n'),
    files: [{ path: '/.git/HEAD', id: 'git_head_exposed', exposed: false }],
  };
}

const ids = (o) => analyze(o, NOW).map((f) => f.id).sort();

test('domaine bien réglé : aucun constat', () => {
  assert.deepStrictEqual(analyze(good(), NOW), []);
});

test('en-têtes manquants', () => {
  const o = good();
  o.home = resp(200, {});
  assert.deepStrictEqual(ids(o), ['clickjacking_unprotected', 'csp_missing', 'hsts_missing', 'nosniff_missing', 'referrer_policy_missing']);
  o.home = resp(200, { ...GOOD_HEADERS, 'strict-transport-security': 'max-age=300' });
  assert.deepStrictEqual(ids(o), ['hsts_short']);
});

test('TLS : certificat expiré, bientôt expiré, non reconnu, protocole ancien', () => {
  const o = good();
  o.tls = { ...o.tls, validTo: '2026-12-01T00:00:00.000Z' };
  assert.strictEqual(analyze(o, NOW)[0].severity, 'critical');
  o.tls = { ...o.tls, validTo: '2026-12-12T00:00:00.000Z' };
  assert.deepStrictEqual(analyze(o, NOW).map((f) => [f.id, f.severity]), [['certificate_expires_soon', 'critical']]);
  o.tls = { ...o.tls, validTo: '2026-12-25T00:00:00.000Z' };
  assert.deepStrictEqual(analyze(o, NOW).map((f) => [f.id, f.severity]), [['certificate_expires_soon', 'medium']]);
  o.tls = { ok: true, protocol: 'TLSv1', authorized: false, authError: 'SELF_SIGNED', validTo: '2027-03-01T00:00:00.000Z' };
  assert.deepStrictEqual(ids(o), ['certificate_invalid', 'tls_outdated']);
  o.tls = { ok: false, error: 'ECONNREFUSED' };
  assert.deepStrictEqual(ids(o), ['https_unreachable']);
});

test('e-mail : DMARC absent, p=none, SPF absent, erreur DNS', () => {
  const o = good();
  o.dmarc = []; o.spf = ['google-site-verification=x'];
  assert.deepStrictEqual(ids(o), ['dmarc_missing', 'spf_missing']);
  o.dmarc = ['v=DMARC1; p=none']; o.spf = ['v=spf1 -all'];
  assert.deepStrictEqual(ids(o), ['dmarc_not_enforced']);
  o.dmarc = null; o.spf = null;
  assert.deepStrictEqual(analyze(o, NOW).map((f) => f.severity), ['info']);
});

test('security.txt : page HTML ou sans Contact refusée', () => {
  const o = good();
  o.secTxt = resp(200, {}, '<html>Not found</html>');
  assert.deepStrictEqual(ids(o), ['security_txt_missing']);
  o.secTxt = resp(404);
  assert.deepStrictEqual(ids(o), ['security_txt_missing']);
});

test('http sans redirection vers https', () => {
  const o = good();
  o.plain = resp(200);
  assert.deepStrictEqual(ids(o), ['http_not_redirected']);
});

// Faux réseau : chaque chemin répond selon la table.
function fakeFetch(table) {
  const seen = [];
  const f = async (url, init) => {
    seen.push({ url, method: init.method });
    const r = table[url] || { status: 404, body: '<html>404</html>' };
    return { status: r.status, url, headers: new Headers(r.headers || {}), text: async () => r.body || '', body: null };
  };
  f.seen = seen;
  return f;
}

function tmpEnv(inputs) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'asext-'));
  const env = { INPUT_DOMAIN: 'example.com', GITHUB_OUTPUT: path.join(dir, 'out'), GITHUB_STEP_SUMMARY: path.join(dir, 'sum') };
  for (const [k, v] of Object.entries(inputs || {})) env['INPUT_' + k.toUpperCase()] = v;
  fs.writeFileSync(env.GITHUB_OUTPUT, ''); fs.writeFileSync(env.GITHUB_STEP_SUMMARY, '');
  return env;
}

const deps = (dmarc) => ({
  resolveTxt: async (name) => (name.startsWith('_dmarc.') ? dmarc : [['v=spf1 -all']]),
  probeTls: async () => ({ ok: true, protocol: 'TLSv1.3', authorized: true, validTo: '2099-01-01T00:00:00.000Z' }),
});

async function quietRun(env, fetchImpl, d) {
  const log = console.log; const lines = [];
  console.log = (...a) => lines.push(a.join(' '));
  try { return { code: await run(env, fetchImpl, d), lines }; } finally { console.log = log; }
}

test('sans clé : .env exposé = échec critique, résumé avec le lien vers l’audit complet', async () => {
  const f = fakeFetch({
    'https://example.com/': { status: 200, headers: GOOD_HEADERS },
    'http://example.com/': { status: 301, headers: { location: 'https://example.com/' } },
    'https://example.com/.env': { status: 200, body: 'APP_KEY=base64:xxx\nDB_PASSWORD=secret\n' },
  });
  const env = tmpEnv();
  const { code, lines } = await quietRun(env, f, deps([['v=DMARC1; p=reject']]));
  assert.strictEqual(code, 1);
  assert.ok(lines.some((l) => l.startsWith('::error title=env_file_exposed')));
  assert.ok(lines.some((l) => l.startsWith('::warning title=security_txt_missing')));
  const md = fs.readFileSync(env.GITHUB_STEP_SUMMARY, 'utf8');
  assert.match(md, /FAILED/);
  assert.ok(md.includes(AUDIT_URL));
  assert.ok(AUDIT_URL.includes('utm_source=github-action'));
  assert.match(fs.readFileSync(env.GITHUB_OUTPUT, 'utf8'), /mode=external/);
  // Requêtes légères : uniquement des GET, sur un nombre fixe d'adresses.
  assert.ok(f.seen.every((r) => r.method === 'GET'));
  assert.strictEqual(f.seen.length, 6);
});

test('sans clé : constats non critiques = succès par défaut, échec si le seuil baisse', async () => {
  const table = {
    'https://example.com/': { status: 200, headers: GOOD_HEADERS },
    'http://example.com/': { status: 301, headers: { location: 'https://example.com/' } },
    'https://example.com/.env': { status: 200, body: '<!doctype html><html>SPA fallback</html>' },
  };
  let r = await quietRun(tmpEnv(), fakeFetch(table), deps([]));
  assert.strictEqual(r.code, 0);
  r = await quietRun(tmpEnv({ 'fail-on-severity': 'high' }), fakeFetch(table), deps([]));
  assert.strictEqual(r.code, 1);
  assert.ok(r.lines.some((l) => l.startsWith('::error title=dmarc_missing')));
});

test('sans clé : seuil invalide refusé', async () => {
  const r = await quietRun(tmpEnv({ 'fail-on-severity': 'huge' }), fakeFetch({}), deps([]));
  assert.strictEqual(r.code, 1);
  assert.ok(r.lines.some((l) => l.includes('fail-on-severity invalid')));
});
