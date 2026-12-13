'use strict';
// IPv4 / CIDR helpers (IPv4 only for the overlay and advertised routes).

function ipToInt(ip) {
  const p = String(ip).split('.');
  if (p.length !== 4) throw new Error(`invalid IPv4 address: ${ip}`);
  let n = 0;
  for (const o of p) {
    if (!/^\d{1,3}$/.test(o) || +o > 255) throw new Error(`invalid IPv4 address: ${ip}`);
    n = n * 256 + +o;
  }
  return n >>> 0;
}

function intToIp(n) {
  return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

function maskOf(bits) {
  return bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
}

function parseCidr(s) {
  const str = String(s).trim();
  const [ip, b] = str.includes('/') ? str.split('/') : [str, '32'];
  if (!/^\d{1,2}$/.test(b) || +b > 32) throw new Error(`invalid CIDR: ${s}`);
  const bits = +b;
  const net = (ipToInt(ip) & maskOf(bits)) >>> 0;
  return { net, bits, start: net, end: (net + 2 ** (32 - bits) - 1) >>> 0 };
}

function isCidr(s) {
  try { parseCidr(s); return /^[\d.]+(\/\d+)?$/.test(String(s)); } catch { return false; }
}

function normCidr(s) {
  const c = parseCidr(s);
  return `${intToIp(c.net)}/${c.bits}`;
}

function contains(outer, inner) {
  const a = parseCidr(outer), b = parseCidr(inner);
  return a.bits <= b.bits && b.start >= a.start && b.end <= a.end;
}

function overlaps(a, b) {
  const x = parseCidr(a), y = parseCidr(b);
  return x.start <= y.end && y.start <= x.end;
}

// For two CIDRs, the overlap is always the more specific one (or null).
function intersect(a, b) {
  if (!overlaps(a, b)) return null;
  return parseCidr(a).bits >= parseCidr(b).bits ? normCidr(a) : normCidr(b);
}

function ipInCidr(ip, cidr) {
  const c = parseCidr(cidr), n = ipToInt(ip);
  return n >= c.start && n <= c.end;
}

// Lowest free host address in `cidr`, skipping network/broadcast and `used`.
function allocate(cidr, used) {
  const c = parseCidr(cidr);
  const taken = new Set([...used].map(ipToInt));
  for (let n = c.start + 1; n < c.end; n++) {
    if ((n & 255) === 0 || (n & 255) === 255) continue;
    if (!taken.has(n)) return intToIp(n);
  }
  throw new Error('address pool exhausted');
}

module.exports = { ipToInt, intToIp, parseCidr, isCidr, normCidr, contains, overlaps, intersect, ipInCidr, allocate };
