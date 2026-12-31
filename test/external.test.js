'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { run } = require('../src/main');
const http = require('node:http');
const { analyze, observe, UA } = require('../src/external');
const { parseRobots } = require('../src/robots');
const { version } = require('../package.json');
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
    files: [{ path: '/.git/HEAD', id: 'git_head_exposed', state: 'absent' }],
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
  assert.deepStrictEqual(analyze(o, NOW).map((f) => [f.id, f.severity]), [['dmarc_unknown', 'info'], ['spf_unknown', 'info']]);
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
    seen.push({ url, method: init.method, headers: init.headers });
    const r = table[url] || { status: 404, body: '<html>404</html>' };
    return new Response(r.body || null, { status: r.status, headers: r.headers });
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

// gapMs 0 : le rythme a son propre test, sur un vrai serveur.
const deps = (dmarc) => ({
  gapMs: 0,
  resolveTxt: async (name) => (name.startsWith('_dmarc.') ? dmarc : [['v=spf1 -all']]),
  probeTls: async () => ({ ok: true, protocol: 'TLSv1.3', authorized: true, validTo: '2099-01-01T00:00:00.000Z' }),
});

async function quietRun(env, fetchImpl, d) {
  const log = console.log; const lines = [];
  console.log = (...a) => lines.push(a.join(' '));
  try { return { code: await run(env, fetchImpl, d), lines }; } finally { console.log = log; }
}

const SITE = {
  'https://example.com/': { status: 200, headers: GOOD_HEADERS },
  'http://example.com/': { status: 301, headers: { location: 'https://example.com/' } },
};
const LEAK = { ...SITE, 'https://example.com/.env': { status: 200, body: 'APP_KEY=base64:xxx\nDB_PASSWORD=motdepasse\n' } };
const paths = (f) => f.seen.map((r) => r.url);

test('par défaut : aucun fichier sensible demandé, et le résumé le dit', async () => {
  for (const inputs of [{}, { 'i-own-this-site': '' }, { 'i-own-this-site': 'false' }]) {
    const f = fakeFetch(LEAK);
    const env = tmpEnv(inputs);
    const { code, lines } = await quietRun(env, f, deps([['v=DMARC1; p=reject']]));
    assert.strictEqual(code, 0);
    assert.deepStrictEqual(paths(f), ['https://example.com/', 'http://example.com/', 'https://example.com/.well-known/security.txt']);
    assert.ok(lines.some((l) => l.startsWith('::notice title=Sensitive files not checked') && l.includes('article 323-1')));
    const md = fs.readFileSync(env.GITHUB_STEP_SUMMARY, 'utf8');
    assert.match(md, /\*\*not checked\*\*.*article 323-1.*i-own-this-site: true/);
    assert.ok(md.includes(AUDIT_URL));
    assert.ok(AUDIT_URL.includes('utm_source=github-action'));
  }
});

test('i-own-this-site : .env présent = échec critique, contenu jamais affiché ni gardé', async () => {
  const f = fakeFetch(LEAK);
  const env = tmpEnv({ 'i-own-this-site': 'true' });
  const { code, lines } = await quietRun(env, f, deps([['v=DMARC1; p=reject']]));
  assert.strictEqual(code, 1);
  assert.ok(lines.some((l) => l.startsWith('i-own-this-site: you declare that example.com is yours')));
  assert.ok(lines.some((l) => l.startsWith('::error title=env_file_exposed')));
  assert.ok(lines.some((l) => l.startsWith('::warning title=security_txt_missing')));
  const md = fs.readFileSync(env.GITHUB_STEP_SUMMARY, 'utf8');
  const out = fs.readFileSync(env.GITHUB_OUTPUT, 'utf8');
  assert.match(md, /FAILED/);
  assert.match(md, /`\/\.git\/HEAD` absent, `\/\.git\/config` absent, `\/\.env` \*\*present\*\*/);
  assert.match(out, /mode=external/);
  assert.doesNotMatch([...lines, md, out].join('\n'), /APP_KEY|DB_PASSWORD|motdepasse|base64/);
  assert.ok(f.seen.every((r) => r.method === 'GET' && r.headers['User-Agent'] === UA));
  assert.deepStrictEqual(paths(f).slice(3), ['/robots.txt', '/.git/HEAD', '/.git/config', '/.env'].map((p) => 'https://example.com' + p));
  const obs = await observe('example.com', { fetchImpl: fakeFetch(LEAK), ownSite: true, ...deps([]) });
  assert.deepStrictEqual(obs.files.at(-1), { path: '/.env', id: 'env_file_exposed', state: 'present' });
});

test('i-own-this-site : toute autre valeur est refusée, sans aucune requête', async () => {
  for (const v of ['yes', '1', 'example.com']) {
    const f = fakeFetch(LEAK);
    const { code, lines } = await quietRun(tmpEnv({ 'i-own-this-site': v }), f, deps([]));
    assert.strictEqual(code, 1);
    assert.ok(lines.some((l) => l.includes('i-own-this-site invalid')));
    assert.strictEqual(f.seen.length, 0);
  }
});

test('robots.txt interdit : fichier non demandé ; robots.txt en erreur : aucun', async () => {
  const own = (table) => { const f = fakeFetch(table); return observe('example.com', { fetchImpl: f, ownSite: true, ...deps([]) }).then((o) => ({ o, f })); };
  let r = await own({ ...LEAK, 'https://example.com/robots.txt': { status: 200, body: 'User-agent: *\nDisallow: /.env\n' } });
  assert.deepStrictEqual(r.o.files.map((x) => x.state), ['absent', 'absent', 'robots']);
  assert.ok(!paths(r.f).includes('https://example.com/.env'));
  // Réponse inutilisable : rien n'est demandé, et robots.txt n'est pas accusé d'interdire.
  for (const robots of [{ status: 503 }, { status: 429 }, { status: 302, headers: { location: 'https://ailleurs.test/robots.txt' } }]) {
    r = await own({ ...LEAK, 'https://example.com/robots.txt': robots });
    assert.deepStrictEqual(r.o.files.map((x) => x.state), ['unknown', 'unknown', 'unknown']);
    assert.strictEqual(r.f.seen.length, 4);
  }
});

test('robots.txt long : règle placée après 4 Kio respectée, jusqu’à 500 Kio', async () => {
  const rule = 'Disallow: /.env\n';
  const own = (size) => {
    const f = fakeFetch({ ...LEAK, 'https://example.com/robots.txt': { status: 200, body: `User-agent: *\n${'# note\n'.repeat(size / 7)}${rule}` } });
    return observe('example.com', { fetchImpl: f, ownSite: true, ...deps([]) }).then((o) => o.files[2].state);
  };
  assert.strictEqual(await own(8 * 1024), 'robots');
  assert.strictEqual(await own(490 * 1024), 'robots');
});

test('état d’un fichier : une preuve pour « présent » comme pour « absent »', async () => {
  const state = async (reply, home = SITE['https://example.com/']) => {
    const f = fakeFetch({ ...SITE, 'https://example.com/': home, 'https://example.com/.env': reply });
    const o = await observe('example.com', { fetchImpl: f, ownSite: true, ...deps([]) });
    return o.files[2].state;
  };
  const down = { status: 503 };
  const cases = [
    ['404', { status: 404 }, 'absent'],
    ['410', { status: 410 }, 'absent'],
    ['403, accueil normal', { status: 403 }, 'absent'],
    ['403, accueil en 403', { status: 403 }, 'unknown', { status: 403 }],
    ['403, accueil en panne', { status: 403 }, 'unknown', down],
    ['404, accueil en panne', { status: 404 }, 'absent', down],
    ['page HTML', { status: 200, body: '\n<!-- app --><!DOCTYPE html><html></html>' }, 'absent'],
    ['contenu non reconnu', { status: 200, body: 'bonjour' }, 'unknown'],
    ['vide', { status: 200 }, 'unknown'],
    ['redirection', { status: 301, headers: { location: 'https://www.example.com/.env' } }, 'unknown'],
    ['401', { status: 401 }, 'unknown'],
    ['429', { status: 429 }, 'unknown'],
    ['500', { status: 500 }, 'unknown'],
    ['défi anti-robot', { status: 403, headers: { 'cf-mitigated': 'challenge' } }, 'unknown'],
    ['.env après 3 Kio de commentaires', { status: 200, body: `${'# note\n'.repeat(440)}DB_PASSWORD=x\n` }, 'present'],
    ['206', { status: 206, body: 'DB_PASSWORD=x\n' }, 'present'],
  ];
  for (const [name, reply, expected, home] of cases) assert.strictEqual(await state(reply, home), expected, name);
});

test('dépôt déployé sur une étiquette : HEAD de 40 caractères reconnu', async () => {
  const f = fakeFetch({ ...SITE, 'https://example.com/.git/HEAD': { status: 200, body: `${'a1'.repeat(20)}\n` } });
  const o = await observe('example.com', { fetchImpl: f, ownSite: true, ...deps([]) });
  assert.strictEqual(o.files[0].state, 'present');
});

test('délai total trop court : non vérifiable, jamais absent, sans échec du travail', async () => {
  const slow = async (url, init) => new Promise((ok, no) => {
    const t = setTimeout(() => ok(new Response(null, { status: 404 })), 5000);
    init.signal.addEventListener('abort', () => { clearTimeout(t); no(init.signal.reason); });
  });
  const env = tmpEnv({ 'i-own-this-site': 'true' });
  const { code, lines } = await quietRun(env, slow, { ...deps([['v=DMARC1; p=reject']]), timeoutMs: 40, totalMs: 100 });
  assert.strictEqual(code, 0);
  const md = fs.readFileSync(env.GITHUB_STEP_SUMMARY, 'utf8');
  for (const f of ['/.git/HEAD', '/.git/config', '/.env']) assert.ok(md.includes(`\`${f}\` could not be checked`), f);
  assert.match(md, /No issue found in what could be checked/);
  assert.match(md, /not a pass and does not fail the job/);
  for (const id of ['headers_unknown', 'security_txt_unknown', 'env_file_exposed']) assert.ok(lines.some((l) => l.startsWith(`::warning title=${id}::`)), id);
  assert.ok(!lines.some((l) => l.includes('robots.txt disallows')));
});

const read = (env) => [fs.readFileSync(env.GITHUB_STEP_SUMMARY, 'utf8'), fs.readFileSync(env.GITHUB_OUTPUT, 'utf8')];
const SEC = { 'https://example.com/.well-known/security.txt': { status: 200, body: 'Contact: mailto:s@example.com\n' } };
const REJECT = [['v=DMARC1; p=reject']];

test('titre : PASSED seul si tout est vérifié, sinon le nombre, fichiers compris', async () => {
  const run1 = async (table, inputs, dmarc = REJECT) => {
    const env = tmpEnv(inputs);
    const { code, lines } = await quietRun(env, fakeFetch({ ...SITE, ...SEC, ...table }), deps(dmarc));
    const [md, out] = read(env);
    return { code, title: md.split('\n')[0], log: lines.find((l) => l.startsWith('AttackScout External Check:')), out };
  };
  const own = { 'i-own-this-site': 'true' };
  const cases = [
    ['tout vérifié', {}, {}, 0, 'PASSED', 0],
    ['tout vérifié, fichiers compris', {}, own, 0, 'PASSED', 0],
    ['un fichier inconnu', { 'https://example.com/.env': { status: 500 } }, own, 0, 'PASSED, but 1 check could not be done', 1],
    ['robots.txt en interdit deux', { 'https://example.com/robots.txt': { status: 200, body: 'User-agent: *\nDisallow: /.git\n' } }, own, 0, 'PASSED, but 2 checks could not be done', 2],
    ['accueil 503 et trois fichiers', { 'https://example.com/': { status: 503 }, 'https://example.com/robots.txt': { status: 503 } }, own, 0, 'PASSED, but 4 checks could not be done', 4],
    ['un fichier présent, un inconnu', { 'https://example.com/.env': { status: 200, body: 'DB_PASSWORD=x\n' }, 'https://example.com/.git/HEAD': { status: 500 } }, own, 1, 'FAILED, and 1 check could not be done', 1],
  ];
  for (const [name, table, inputs, code, verdict, count] of cases) {
    const r = await run1(table, inputs);
    assert.strictEqual(r.code, code, name);
    assert.strictEqual(r.title, `## AttackScout External Check: example.com - ${verdict}`, name);
    assert.ok(r.log.startsWith(`AttackScout External Check: example.com, ${verdict}, `), `${name} : ${r.log}`);
    assert.match(r.out, new RegExp(`^unverified-count=${count}$`, 'm'), name);
  }
});

test('en-têtes : jugés seulement sur un accueil en 2xx', async () => {
  const headers = async (home) => {
    const o = await observe('example.com', { fetchImpl: fakeFetch({ ...SITE, ...SEC, 'https://example.com/': home }), ...deps(REJECT) });
    return analyze(o).filter((f) => f.family === 'headers').map((f) => [f.id, f.severity]);
  };
  for (const home of [{ status: 403 }, { status: 503 }, { status: 429 }, { status: 404 }, { status: 500 }, { status: 304 }, { status: 200, headers: { 'cf-mitigated': 'challenge' } }]) {
    assert.deepStrictEqual(await headers(home), [['headers_unknown', 'info']], JSON.stringify(home));
  }
  assert.strictEqual((await headers({ status: 200 })).length, 5);
  assert.strictEqual((await headers({ status: 204 })).length, 5);
});

test('accueil : coupure ou boucle = high ; délai dépassé ou redirection refusée = non vérifiable', async () => {
  const headers = async (home) => {
    const f = fakeFetch({ ...SITE, ...SEC, 'https://example.com/': home || { status: 200 } });
    const fetchImpl = async (url, init) => { if (url === 'https://example.com/' && home.error) throw home.error; return f(url, init); };
    const o = await observe('example.com', { fetchImpl, ...deps(REJECT) });
    return analyze(o).filter((x) => x.family === 'headers').map((x) => [x.id, x.severity]);
  };
  assert.deepStrictEqual(await headers({ error: new TypeError('fetch failed') }), [['homepage_unreachable', 'high']]);
  assert.deepStrictEqual(await headers({ status: 302, headers: { location: '/' } }), [['homepage_unreachable', 'high']]);
  assert.deepStrictEqual(await headers({ error: new DOMException('The operation was aborted due to timeout', 'TimeoutError') }), [['headers_unknown', 'info']]);
  assert.deepStrictEqual(await headers({ status: 302, headers: { location: 'https://ailleurs.test/' } }), [['headers_unknown', 'info']]);
});

test('http:// : panne ou délai = non vérifiable ; port fermé = rien à rediriger', () => {
  const o = good();
  for (const plain of [resp(503), { ok: false, error: 'timeout', kind: 'timeout' }]) {
    o.plain = plain;
    assert.deepStrictEqual(analyze(o, NOW).map((f) => [f.id, f.severity]), [['http_redirect_unknown', 'info']]);
  }
  o.plain = { ok: false, error: 'fetch failed', kind: 'failed' };
  assert.deepStrictEqual(ids(o), []);
});

test('domaine nu vers www : le résumé et le journal disent quel nom donner', async () => {
  const table = {
    'https://example.com/': { status: 301, headers: { location: 'https://www.example.com/' } },
    'https://www.example.com/': { status: 200, headers: GOOD_HEADERS },
  };
  const d = { ...deps(REJECT), lookup: async () => [{ address: '203.0.113.7', family: 4 }] };
  const advice = 'example.com redirects to www.example.com: set domain to it';
  let env = tmpEnv();
  let r = await quietRun(env, fakeFetch(table), d);
  assert.ok(read(env)[0].includes(`**${advice}.**`));
  assert.ok(r.lines.some((l) => l.startsWith('::notice title=') && l.endsWith(`::${advice}`)));
  // Conseil suivi : plus d'avis, et DMARC et SPF restent lus sur example.com.
  env = tmpEnv({ domain: 'www.example.com' });
  const asked = [];
  r = await quietRun(env, fakeFetch(table), { ...d, resolveTxt: async (name) => { asked.push(name); return d.resolveTxt(name); } });
  assert.ok(!read(env)[0].includes('set domain to it'));
  assert.deepStrictEqual(asked.sort(), ['_dmarc.example.com', 'example.com']);
  assert.ok(!r.lines.some((l) => l.includes('dmarc_missing') || l.includes('spf_missing')));
});

test('fichier non vérifiable : jamais annoncé absent', async () => {
  const env = tmpEnv({ 'i-own-this-site': 'true' });
  const f = fakeFetch({ ...SITE, 'https://example.com/.env': { status: 503 }, 'https://example.com/.git/HEAD': { status: 403, headers: { 'cf-mitigated': 'challenge' } } });
  const { lines } = await quietRun(env, f, deps([]));
  assert.match(fs.readFileSync(env.GITHUB_STEP_SUMMARY, 'utf8'), /`\/\.git\/HEAD` could not be checked, `\/\.git\/config` absent, `\/\.env` could not be checked/);
  assert.ok(lines.some((l) => l.startsWith('::warning title=env_file_exposed::/.env could not be checked')));
});

test('parseRobots : groupe nommé, règle la plus longue, joker, fin', () => {
  assert.strictEqual(parseRobots('')('/.env'), true);
  assert.strictEqual(parseRobots('<html>404</html>')('/.env'), true);
  assert.strictEqual(parseRobots('User-agent: *\nDisallow: /')('/.env'), false);
  assert.strictEqual(parseRobots('User-agent: *\nDisallow:')('/.env'), true);
  assert.strictEqual(parseRobots('User-agent: Autre\nDisallow: /')('/.env'), true);
  const nomme = parseRobots('User-agent: *\nDisallow: /\n\nUser-agent: autre\nUser-agent: AttackScout-Probe # sonde\nDisallow: /.git\nAllow: /.git/HEAD$');
  assert.deepStrictEqual(['/.env', '/.git/config', '/.git/HEAD'].map(nomme), [true, false, true]);
  assert.strictEqual(parseRobots('user-agent: *\r\ndisallow: /*env$')('/.env'), false);
  const rule = (p) => parseRobots(`User-agent: *\nDisallow: ${p}`)('/.git/config');
  assert.deepStrictEqual(['/.git', '/*/config', '*git*fig$', '/.git/config$', '/.git*'].map(rule), [false, false, false, false, false]);
  assert.deepStrictEqual(['/.git$', '/git', '/*/confi$', '*config*git', '/.git/config*x'].map(rule), [true, true, true, true, true]);
});

test('redirection refusée : la raison, aucune requête là-bas, en-têtes non vérifiables', async () => {
  const inside = async (host) => [{ address: { 'intra.example.com': '10.0.0.8', 'v6.example.com': 'fd00::1' }[host] || '203.0.113.7', family: host.startsWith('v6') ? 6 : 4 }];
  const cases = [
    ['https://ailleurs.test/', 'redirect to another site, ailleurs.test'],
    ['https://notexample.com/', 'redirect to another site, notexample.com'],
    ['https://example.com.ailleurs.test/', 'redirect to another site, example.com.ailleurs.test'],
    ['http://localhost/', 'redirect to an internal name'],
    ['http://metadata.google.internal/', 'redirect to an internal name'],
    ['http://routeur.lan./', 'redirect to an internal name'],
    ['https://intra.example.com/', 'redirect to an internal address'],
    ['https://v6.example.com/', 'redirect to an internal address'],
    ['https://example.com:8443/', 'redirect to a port'],
    ['http://example.com:22/', 'redirect to a port'],
    ['/.env', 'redirect to a sensitive path'],
    ['/%2Egit/HEAD', 'redirect to a sensitive path'],
    ['/sauvegarde.zip', 'redirect to a sensitive path'],
    ['/wp-config.php.bak', 'redirect to a sensitive path'],
    ['https://moi:motdepasse@example.com/', 'redirect to a non-web address'],
    ['ftp://example.com/', 'redirect to a non-web address'],
    ['/%zz', 'redirect to an invalid address'],
  ];
  for (const [location, error] of cases) {
    const f = fakeFetch({ ...SITE, 'https://example.com/': { status: 302, headers: { location } } });
    const o = await observe('example.com', { fetchImpl: f, lookup: inside, ...deps([]) });
    assert.strictEqual(o.home.error, error, location);
    assert.deepStrictEqual(paths(f), ['https://example.com/', 'http://example.com/', 'https://example.com/.well-known/security.txt'], location);
    const [found] = analyze(o).filter((x) => x.family === 'headers');
    assert.deepStrictEqual([found.id, found.severity], ['headers_unknown', 'info']);
    assert.ok(!found.title.includes('motdepasse'));
  }
});

test('redirection suivie : même site, avec ou sans www, sous-domaine public, /.well-known/', async () => {
  const pub = async () => [{ address: '203.0.113.7', family: 4 }];
  for (const [domain, target] of [['example.com', 'https://www.example.com/'], ['www.example.com', 'https://example.com/fr'], ['example.com', 'https://shop.example.com/'], ['example.com', 'https://example.com/.well-known/accueil']]) {
    const f = fakeFetch({ [`https://${domain}/`]: { status: 301, headers: { location: target } }, [target]: { status: 200, headers: GOOD_HEADERS } });
    const o = await observe(domain, { fetchImpl: f, lookup: pub, ...deps([]) });
    assert.strictEqual(o.home.url, target);
    assert.strictEqual(o.home.status, 200);
  }
});

test('redirections : cinq au plus, jamais vers une adresse IP', async () => {
  const loop = fakeFetch({ 'https://example.com/': { status: 302, headers: { location: '/' } } });
  let o = await observe('example.com', { fetchImpl: loop, ...deps([]) });
  assert.strictEqual(o.home.error, 'too many redirects');
  assert.strictEqual(paths(loop).filter((u) => u === 'https://example.com/').length, 6);
  for (const location of ['http://127.0.0.1/', 'http://[::1]/', 'http://2130706433/']) {
    const f = fakeFetch({ 'https://example.com/': { status: 302, headers: { location } } });
    o = await observe('example.com', { fetchImpl: f, ...deps([]) });
    assert.strictEqual(o.home.error, 'redirect to an IP address');
    assert.ok(paths(f).every((u) => new URL(u).hostname === 'example.com'));
  }
});

// Vrai serveur HTTP local, rythme par défaut.
test('serveur local : une requête par seconde, Range, lecture limitée aux premiers octets', async () => {
  const seen = []; let sent = 0;
  const srv = http.createServer((req, res) => {
    seen.push({ at: performance.now(), url: req.url, range: req.headers.range, ua: req.headers['user-agent'] });
    if (req.url !== '/.env') { res.writeHead(404); res.end(); return; }
    // Ignore Range et enverrait 64 Mio : l'outil coupe bien avant.
    res.writeHead(200);
    res.write('DB_PASSWORD=motdepasse\n');
    const more = () => { while (!res.destroyed && sent < 64 << 20) { sent += 65536; if (!res.write(Buffer.alloc(65536, 88))) { res.once('drain', more); return; } } res.end(); };
    more();
  });
  await new Promise((r) => { srv.listen(0, '127.0.0.1', r); });
  try {
    const local = (url, init) => fetch(`http://127.0.0.1:${srv.address().port}${new URL(url).pathname}`, init);
    const { gapMs, ...d } = deps([]);
    const o = await observe('example.com', { fetchImpl: local, ownSite: true, ...d });
    assert.deepStrictEqual(seen.map((r) => r.url), ['/', '/', '/.well-known/security.txt', '/robots.txt', '/.git/HEAD', '/.git/config', '/.env']);
    for (let i = 1; i < seen.length; i++) assert.ok(seen[i].at - seen[i - 1].at > 900, `écart ${i} : ${seen[i].at - seen[i - 1].at} ms`);
    assert.ok(seen.every((r) => r.ua === `attackscout-external-check/${version} (+https://github.com/AttackScout/attackscout-check)`));
    assert.deepStrictEqual(seen.map((r) => r.range), [undefined, undefined, undefined, undefined, 'bytes=0-511', 'bytes=0-511', 'bytes=0-4095']);
    assert.strictEqual(o.files[2].state, 'present');
    assert.ok(!JSON.stringify(o).includes('motdepasse'));
    assert.ok(sent < 32 << 20, `${sent} octets envoyés`);
  } finally { srv.close(); srv.closeAllConnections(); }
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
