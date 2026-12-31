'use strict';
// robots.txt (RFC 9309), reduced to one question: may this action read a path?
// A group naming this action, or the AttackScout probe, wins over the "*" group.
const AGENTS = ['attackscout-external-check', 'attackscout-probe'];

function matches(pattern, path) {
  const end = pattern.endsWith('$');
  const [first, ...rest] = (end ? pattern.slice(0, -1) : pattern).split('*');
  if (!path.startsWith(first)) return false;
  let at = first.length;
  if (!rest.length) return !end || at === path.length;
  const last = end ? rest.pop() : '';
  for (const part of rest) {
    const found = path.indexOf(part, at);
    if (found < 0) return false;
    at = found + part.length;
  }
  return path.length - last.length >= at && path.endsWith(last);
}

// Returns allowed(path).
function parseRobots(text) {
  const own = []; const any = [];
  let named = false;
  let targets = new Set();
  let inRules = true;
  for (const line of text.split(/\r\n|\r|\n/)) {
    const m = line.replace(/#.*$/, '').match(/^\s*(user-agent|allow|disallow)\s*:\s*(.*?)\s*$/i);
    if (!m) continue;
    const key = m[1].toLowerCase();
    if (key === 'user-agent') {
      if (inRules) { targets = new Set(); inRules = false; }
      const agent = m[2].toLowerCase();
      if (AGENTS.includes(agent)) { named = true; targets.add(own); }
      if (agent === '*') targets.add(any);
    } else {
      inRules = true;
      if (m[2]) for (const rules of targets) rules.push({ allow: key === 'allow', pattern: m[2] });
    }
  }
  const rules = named ? own : any;
  // The longest pattern wins; at equal length, allow wins.
  return (path) => {
    let best = null;
    for (const r of rules) {
      if (!matches(r.pattern, path)) continue;
      if (!best || r.pattern.length > best.pattern.length || (r.pattern.length === best.pattern.length && r.allow)) best = r;
    }
    return !best || best.allow;
  };
}

module.exports = { parseRobots };
