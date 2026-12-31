'use strict';
// Where a redirect may lead: the same site, a public name, no port, no sensitive path.
// Error messages never quote the address: it can carry a password or a token.
const net = require('node:net');

const INTERNAL_NAME = /(^|\.)(localhost|local|localdomain|internal|intranet|lan|home|corp|private|home\.arpa)$/;
// Hidden files (except /.well-known/), backups, dumps, configuration copies, diagnostic pages.
const SENSITIVE_PATH = /\/\.(?!well-known(\/|$))|\.(bak|old|orig|save|swp|sql|zip|tar|t?gz|7z|rar|log|env|key|pem)$|wp-config|phpinfo|server-status/i;

const INTERNAL = new net.BlockList();
for (const [address, bits] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.168.0.0', 16]]) INTERNAL.addSubnet(address, bits, 'ipv4');
for (const [address, bits] of [['::', 127], ['fc00::', 7], ['fe80::', 10]]) INTERNAL.addSubnet(address, bits, 'ipv6');

// The domain asked for, with or without www, and its subdomains.
function sameSite(host, site) {
  const base = site.replace(/^www\./, '');
  return host === base || host.endsWith(`.${base}`);
}

const refusal = (reason) => Object.assign(new Error(reason), { kind: 'refused' });

// Returns the address to follow, or throws the reason of the refusal.
// web: { site: domain asked for, lookup: host => [{ address, family }] }
async function redirectTarget(location, from, { site, lookup }) {
  let next; let path;
  try {
    next = new URL(location, from);
    path = decodeURIComponent(next.pathname);
  } catch { throw refusal('redirect to an invalid address'); }
  const host = next.hostname.replace(/^\[|\]$|\.$/g, '');
  if (!/^https?:$/.test(next.protocol) || next.username || next.password) throw refusal('redirect to a non-web address');
  if (net.isIP(host)) throw refusal('redirect to an IP address');
  if (next.port) throw refusal('redirect to a port');
  if (!host.includes('.') || INTERNAL_NAME.test(host)) throw refusal('redirect to an internal name');
  if (!sameSite(host, site)) throw refusal(`redirect to another site, ${host}`);
  if (SENSITIVE_PATH.test(path)) throw refusal('redirect to a sensitive path');
  if (host !== site) {
    // A public name can still point inside the network the action runs in.
    const addresses = await lookup(host).catch(() => []);
    if (addresses.some((a) => INTERNAL.check(a.address, a.family === 6 ? 'ipv6' : 'ipv4'))) throw refusal('redirect to an internal address');
  }
  next.hash = '';
  return next.href;
}

module.exports = { redirectTarget };
