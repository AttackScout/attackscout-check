'use strict';
const { isIP } = require('node:net');
const { PRICING_URL, AUDIT_URL } = require('./links');

const GRADES = ['A', 'B', 'C', 'D', 'E', 'F'];
const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical', 'blocking'];

function parseOptions(raw) {
  const minGrade = (raw.minGrade || '').trim().toUpperCase();
  if (minGrade && !GRADES.includes(minGrade)) {
    throw new Error(`min-grade invalid: "${raw.minGrade}" (expected A to F or empty)`);
  }
  const sev = (raw.failOnSeverity || 'none').trim().toLowerCase();
  if (sev !== 'none' && !SEVERITIES.includes(sev)) {
    throw new Error(`fail-on-severity invalid: "${raw.failOnSeverity}" (expected none, low, medium, high, critical or blocking)`);
  }
  return { minGrade, failOnSeverity: sev, failOnPartial: /^(true|1|yes)$/i.test(raw.failOnPartial || '') };
}

// A name only: no IP address, no port, no credentials.
function normalizeDomain(input) {
  const bad = () => new Error(`domain invalid: "${input}" (expected a name such as example.com, without port or IP address)`);
  const d = (input || '').trim().replace(/^https?:\/\//i, '').replace(/[/?#].*$/, '');
  if (!d || /[@:\s\\]/.test(d)) throw bad();
  let host;
  try { host = new URL(`http://${d}`).hostname.replace(/\.$/, ''); } catch { throw bad(); }
  if (!host.includes('.') || isIP(host)) throw bad();
  return host;
}

// Declaration that the site belongs to the person running the action: "true" and nothing else.
function parseOwnSite(raw) {
  const v = (raw || '').trim().toLowerCase();
  if (v === 'true') return true;
  if (v === '' || v === 'false') return false;
  throw new Error(`i-own-this-site invalid: "${raw}" (expected true or false)`);
}

function failedFindings(result) {
  return (result.findings || []).filter((f) => f.status === 'fail' && !f.superseded);
}

function worstSeverity(findings) {
  let worst = -1;
  for (const f of findings) worst = Math.max(worst, SEVERITIES.indexOf(f.severity));
  return worst < 0 ? '' : SEVERITIES[worst];
}

// Retourne { passed, reasons[], failed[], worst }.
function evaluate(result, opts) {
  const failed = failedFindings(result);
  const worst = worstSeverity(failed);
  const reasons = [];
  const grade = result.grade || '';
  if (!grade) {
    if (opts.failOnPartial) reasons.push('partial grade (fewer than 70% of checks verified)');
  } else if (opts.minGrade && GRADES.indexOf(grade) > GRADES.indexOf(opts.minGrade)) {
    reasons.push(`grade ${grade} is below the minimum ${opts.minGrade}`);
  }
  if (opts.failOnSeverity !== 'none') {
    const limit = SEVERITIES.indexOf(opts.failOnSeverity);
    const hits = failed.filter((f) => SEVERITIES.indexOf(f.severity) >= limit);
    if (hits.length) reasons.push(`${hits.length} failed check(s) with severity ${opts.failOnSeverity} or worse`);
  }
  return { passed: reasons.length === 0, reasons, failed, worst };
}

function esc(s) {
  return String(s).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function summary(result, verdict, opts, siteUrl) {
  const grade = result.grade || 'partial';
  const lines = [
    `## AttackScout Check: ${esc(result.domain)}`,
    '',
    `${verdict.passed ? 'PASSED' : 'FAILED'} - grade **${grade}**, ${verdict.failed.length} failed check(s)` +
      (verdict.worst ? `, worst severity **${verdict.worst}**` : ''),
    '',
  ];
  if (!verdict.passed) {
    for (const r of verdict.reasons) lines.push(`- ${esc(r)}`);
    lines.push('');
  }
  const thresholds = [];
  if (opts.minGrade) thresholds.push(`min-grade ${opts.minGrade}`);
  if (opts.failOnSeverity !== 'none') thresholds.push(`fail-on-severity ${opts.failOnSeverity}`);
  if (opts.failOnPartial) thresholds.push('fail-on-partial');
  lines.push(`Thresholds: ${thresholds.join(', ') || 'none'}`, '');
  if (verdict.failed.length) {
    lines.push('| Check | Family | Severity | Code |', '|---|---|---|---|');
    const sorted = [...verdict.failed].sort((a, b) => SEVERITIES.indexOf(b.severity) - SEVERITIES.indexOf(a.severity));
    for (const f of sorted.slice(0, 25)) {
      lines.push(`| ${esc(f.id)} | ${esc(f.family)} | ${esc(f.severity || '')} | ${esc(f.code)} |`);
    }
    if (sorted.length > 25) lines.push('', `... and ${sorted.length - 25} more.`);
    lines.push('');
  }
  const soon = (result.deadlines || []).filter((d) => d.urgency === 'now' || d.urgency === 'this_month').slice(0, 5);
  if (soon.length) {
    lines.push('Upcoming deadlines:', '');
    for (const d of soon) lines.push(`- ${esc(String(d.date).slice(0, 10))}: ${esc(d.control)} ${esc(d.code)} (${esc(d.urgency)})`);
    lines.push('');
  }
  lines.push(`Public audit by [AttackScout](${siteUrl}) - what is visible from the Internet, nothing more.`, '');
  lines.push(`[Surveiller ce domaine](${PRICING_URL})`);
  return lines.join('\n');
}

// Mode sans clé : constats locaux, seuil de gravité seulement.
// Gravité info : non vérifiable, affiché, sans effet sur le résultat.
function evaluateExternal(findings, failOnSeverity) {
  const failed = findings.filter((f) => f.severity !== 'info');
  const worst = worstSeverity(failed);
  const reasons = [];
  if (failOnSeverity !== 'none') {
    const limit = SEVERITIES.indexOf(failOnSeverity);
    const hits = failed.filter((f) => SEVERITIES.indexOf(f.severity) >= limit);
    for (const f of hits) reasons.push(`${f.severity}: ${f.title}`);
  }
  const unverified = findings.filter((f) => f.severity === 'info');
  return { passed: reasons.length === 0, reasons, failed, worst, unverified };
}

const FILE_STATES = { present: '**present**', absent: 'absent', unknown: 'could not be checked', robots: 'not checked (robots.txt)' };

// Why nothing is looked for without a declaration.
const WHY_NOT_CHECKED = "Looking for private files without the owner's agreement can be an offence (in France, article 323-1 of the Penal Code).";

// What was done about the sensitive files, in one line.
function filesLine(files) {
  if (!files) return 'Sensitive files (`.git`, `.env`): **not checked**. ' + WHY_NOT_CHECKED + ' If this site is yours, set `i-own-this-site: true` to check them.';
  return `Sensitive files, declared as your own site: ${files.map((f) => `\`${f.path}\` ${FILE_STATES[f.state]}`).join(', ')}.${files.some((f) => f.state !== 'present' && f.state !== 'absent') ? ' A file that could not be checked, or was not, is not a pass and does not fail the job.' : ''}`;
}

// Checks that could not be done, files included when the site was declared as one's own.
// The five security headers are read together and count as one.
function unverifiedCount(verdict, files) {
  return verdict.unverified.length + (files || []).filter((f) => f.state === 'unknown' || f.state === 'robots').length;
}

// PASSED alone is said only when everything was checked.
function headline(verdict, files) {
  const n = unverifiedCount(verdict, files);
  if (!n) return verdict.passed ? 'PASSED' : 'FAILED';
  return `${verdict.passed ? 'PASSED, but' : 'FAILED, and'} ${n} check${n > 1 ? 's' : ''} could not be done`;
}

const movedLine = (domain, movedTo) => `${domain} redirects to ${movedTo}: set domain to it`;

function externalSummary(domain, verdict, failOnSeverity, { files = null, movedTo = '' } = {}) {
  const lines = [
    `## AttackScout External Check: ${esc(domain)} - ${headline(verdict, files)}`,
    '',
    `${verdict.failed.length} issue(s) visible from the Internet` +
      (verdict.worst ? `, worst severity **${verdict.worst}**` : ''),
    '',
    `Threshold: fail-on-severity ${failOnSeverity}`,
    '',
  ];
  if (movedTo) lines.push(`**${esc(movedLine(domain, movedTo))}.** The certificate and the sensitive files are checked on the name you give.`, '');
  if (verdict.failed.length) {
    lines.push('| Severity | Family | Issue | Fix |', '|---|---|---|---|');
    const sorted = [...verdict.failed].sort((a, b) => SEVERITIES.indexOf(b.severity) - SEVERITIES.indexOf(a.severity));
    for (const f of sorted) lines.push(`| ${esc(f.severity)} | ${esc(f.family)} | ${esc(f.title)} | ${esc(f.fix)} |`);
    lines.push('');
  } else {
    lines.push(`No issue found in ${verdict.unverified.length ? 'what could be checked' : 'headers, TLS, DMARC/SPF and security.txt'}.`, '');
  }
  if (verdict.unverified.length) {
    lines.push('Could not be checked, which is not a pass and does not fail the job:', '');
    for (const f of verdict.unverified) lines.push(`- ${esc(f.title)}. ${esc(f.fix)}`);
    lines.push('');
  }
  lines.push(filesLine(files), '');
  lines.push('Checked with plain public requests (DNS, one TLS handshake, a few GET), no account.', '');
  lines.push(`[Full audit of ${esc(domain)}: grade A to F, deadlines, exposed software](${AUDIT_URL})`);
  return lines.join('\n');
}

module.exports = { WHY_NOT_CHECKED, parseOptions, parseOwnSite, normalizeDomain, evaluate, summary, evaluateExternal, unverifiedCount, headline, movedLine, externalSummary, GRADES, SEVERITIES };
