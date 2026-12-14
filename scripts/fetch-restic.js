#!/usr/bin/env node
'use strict';
// Downloads restic for Windows (the backup engine Windows agents use) from the
// official GitHub release, verifies it against the release's SHA256SUMS, and
// saves it as agent/vendor/restic.exe. Agents fetch it from this server and
// check its SHA-256 before running it.
//
//   node scripts/fetch-restic.js            (or --if-missing)
//   RESTIC_VERSION=0.18.0 node scripts/fetch-restic.js
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const crypto = require('node:crypto');

const VERSION = process.env.RESTIC_VERSION || '0.18.0';
const BASE = `https://github.com/restic/restic/releases/download/v${VERSION}`;
const ZIP = `restic_${VERSION}_windows_amd64.zip`;
const OUT = path.join(__dirname, '..', 'agent', 'vendor', 'restic.exe');

async function download(url) {
  const res = await fetch(url, { redirect: 'follow' });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return Buffer.from(await res.arrayBuffer());
}

// Minimal ZIP reader: returns the first .exe entry.
function extractExe(zip) {
  let eocd = -1;
  for (let i = zip.length - 22; i >= Math.max(0, zip.length - 65557); i--) if (zip.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new Error('not a zip file');
  const count = zip.readUInt16LE(eocd + 10);
  let p = zip.readUInt32LE(eocd + 16);
  for (let n = 0; n < count; n++) {
    if (zip.readUInt32LE(p) !== 0x02014b50) throw new Error('bad zip directory');
    const method = zip.readUInt16LE(p + 10), csize = zip.readUInt32LE(p + 20), size = zip.readUInt32LE(p + 24);
    const nameLen = zip.readUInt16LE(p + 28), extraLen = zip.readUInt16LE(p + 30), commentLen = zip.readUInt16LE(p + 32), local = zip.readUInt32LE(p + 42);
    const name = zip.subarray(p + 46, p + 46 + nameLen).toString();
    p += 46 + nameLen + extraLen + commentLen;
    if (!name.toLowerCase().endsWith('.exe')) continue;
    const start = local + 30 + zip.readUInt16LE(local + 26) + zip.readUInt16LE(local + 28);
    const data = zip.subarray(start, start + csize);
    const out = method === 0 ? Buffer.from(data) : method === 8 ? zlib.inflateRawSync(data) : null;
    if (!out) throw new Error(`unsupported zip compression ${method}`);
    if (out.length !== size) throw new Error('zip entry size mismatch');
    return out;
  }
  throw new Error('no .exe in the zip');
}

async function main() {
  if (process.argv.includes('--if-missing') && fs.existsSync(OUT)) return console.log(`already installed: ${path.relative(process.cwd(), OUT)}`);
  console.log(`downloading restic ${VERSION} for Windows…`);
  const sums = (await download(`${BASE}/SHA256SUMS`)).toString();
  const want = sums.split('\n').map((l) => l.trim().split(/\s+/)).find(([, f]) => f === ZIP)?.[0];
  if (!want) throw new Error(`${ZIP} is not listed in SHA256SUMS`);
  const zip = await download(`${BASE}/${ZIP}`);
  const got = crypto.createHash('sha256').update(zip).digest('hex');
  if (got !== want) throw new Error(`checksum mismatch for ${ZIP}; refusing to install`);
  const exe = extractExe(zip);
  fs.mkdirSync(path.dirname(OUT), { recursive: true });
  fs.writeFileSync(OUT, exe);
  console.log(`installed ${path.relative(process.cwd(), OUT)} (${(exe.length / 1048576).toFixed(1)} MB, sha256 ${crypto.createHash('sha256').update(exe).digest('hex').slice(0, 16)}…)`);
}

if (require.main === module) main().catch((e) => { console.error(`error: ${e.message}`); process.exit(1); });
module.exports = { extractExe };
