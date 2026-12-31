'use strict';
const fs = require('node:fs');
const { runScan } = require('./api');
const { observe, analyze } = require('./external');
const { WHY_NOT_CHECKED, parseOptions, parseOwnSite, normalizeDomain, evaluate, summary, evaluateExternal, unverifiedCount, headline, movedLine, externalSummary } = require('./check');

function input(name, env) {
  return (env[`INPUT_${name.toUpperCase()}`] || '').trim();
}

function setOutput(name, value, env) {
  if (env.GITHUB_OUTPUT) fs.appendFileSync(env.GITHUB_OUTPUT, `${name}=${String(value).replace(/\r?\n/g, ' ')}\n`);
}

// Sans clé : contrôles publics faits depuis le runner, aucun compte.
async function runExternal(env, domain, deps) {
  const out = (n, v) => setOutput(n, v, env);
  const { failOnSeverity } = parseOptions({ failOnSeverity: input('fail-on-severity', env) || 'critical' });
  const ownSite = parseOwnSite(input('i-own-this-site', env));
  if (ownSite) {
    console.log(`i-own-this-site: you declare that ${domain} is yours, or that its owner authorised you in writing. Looking for /.git/HEAD, /.git/config and /.env: only "present", "absent", "could not be checked" or "not checked (robots.txt)" is reported, never the content.`);
  } else {
    console.log(`::notice title=Sensitive files not checked::${WHY_NOT_CHECKED} If this site is yours, set i-own-this-site: true to look for .git and .env`);
  }
  const totalMs = Math.max(Number(input('timeout-seconds', env)) || 90, 1) * 1000;
  const obs = await observe(domain, { timeoutMs: Math.min(totalMs, 60000) / 4, totalMs, ownSite, ...deps });
  const findings = analyze(obs);
  const verdict = evaluateExternal(findings, failOnSeverity);
  out('grade', '');
  out('failed-count', verdict.failed.length);
  out('worst-severity', verdict.worst);
  out('unverified-count', unverifiedCount(verdict, obs.files));
  out('scan-id', '');
  out('passed', verdict.passed);
  out('mode', 'external');
  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, externalSummary(domain, verdict, failOnSeverity, obs) + '\n');
  console.log(`AttackScout External Check: ${domain}, ${headline(verdict, obs.files)}, ${verdict.failed.length} issue(s), worst ${verdict.worst || 'none'}`);
  if (obs.movedTo) console.log(`::notice title=Another name serves the pages::${movedLine(domain, obs.movedTo)}`);
  for (const f of verdict.failed) console.log(`${verdict.reasons.some((r) => r.endsWith(f.title)) ? '::error' : '::warning'} title=${f.id}::${f.title}. Fix: ${f.fix}`);
  for (const f of verdict.unverified) console.log(`::warning title=${f.id}::Could not be checked, this is not a pass. ${f.title}`);
  for (const f of obs.files || []) {
    if (f.state === 'unknown') console.log(`::warning title=${f.id}::${f.path} could not be checked: this is not a pass, and it does not fail the job`);
    if (f.state === 'robots') console.log(`::notice title=${f.id}::${f.path} not checked: robots.txt disallows it`);
  }
  return verdict.passed ? 0 : 1;
}

// Retourne le code de sortie. La clé est masquée dans les journaux.
async function run(env = process.env, fetchImpl = fetch, deps = {}) {
  const out = (n, v) => setOutput(n, v, env);
  const apiKey = input('api-key', env);
  try {
    const domain = normalizeDomain(input('domain', env));
    if (!apiKey) return await runExternal(env, domain, { fetchImpl, ...deps });
    console.log(`::add-mask::${apiKey}`);
    const opts = parseOptions({
      minGrade: env['INPUT_MIN-GRADE'] !== undefined ? env['INPUT_MIN-GRADE'] : 'C',
      failOnSeverity: input('fail-on-severity', env) || 'none',
      failOnPartial: input('fail-on-partial', env),
    });
    if (parseOwnSite(input('i-own-this-site', env))) console.log('::notice title=AttackScout Check::i-own-this-site has no effect with api-key: the API runs the public audit only.');
    const apiUrl = input('api-url', env) || 'https://attackscout.com';
    const timeoutMs = (Number(input('timeout-seconds', env)) || 90) * 1000;
    const result = await runScan({ apiUrl, apiKey, domain, timeoutMs, fetchImpl });
    const verdict = evaluate(result, opts);
    out('grade', result.grade || '');
    out('failed-count', verdict.failed.length);
    out('worst-severity', verdict.worst);
    out('scan-id', result.id || '');
    out('passed', verdict.passed);
    out('mode', 'api');
    const md = summary(result, verdict, opts, apiUrl.replace(/\/+$/, ''));
    if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, md + '\n');
    console.log(`AttackScout: ${domain} grade ${result.grade || 'partial'}, ${verdict.failed.length} failed check(s)`);
    for (const r of verdict.reasons) console.log(`::error title=AttackScout Check::${r}`);
    return verdict.passed ? 0 : 1;
  } catch (e) {
    const msg = apiKey ? e.message.split(apiKey).join('***') : e.message;
    console.log(`::error title=AttackScout Check::${msg}`);
    return 1;
  }
}

if (require.main === module) run().then((c) => { process.exitCode = c; });

module.exports = { run };
