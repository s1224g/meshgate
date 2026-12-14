#!/usr/bin/env node
'use strict';
// Downloads the IEEE MAC address registry (who makes which network card) and
// saves a compact lookup table as server/vendor/oui.txt. The Network page uses
// it to show each discovered device's manufacturer. Restart the server after.
//
//   node scripts/fetch-oui.js                   (or --if-missing, --from DIR with local CSV copies)
const fs = require('node:fs');
const path = require('node:path');

const OUT = path.join(__dirname, '..', 'server', 'vendor', 'oui.txt');
const FILES = [
  ['https://standards-oui.ieee.org/oui/oui.csv', 'oui.csv'],          // MA-L: 24-bit prefixes
  ['https://standards-oui.ieee.org/oui28/mam.csv', 'mam.csv'],        // MA-M: 28-bit
  ['https://standards-oui.ieee.org/oui36/oui36.csv', 'oui36.csv'],    // MA-S: 36-bit
];

// RFC 4180 CSV (quoted fields may contain commas, quotes and newlines).
function parseCsv(text) {
  const rows = [];
  let row = [], field = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"' && text[i + 1] === '"') { field += '"'; i++; } else if (c === '"') q = false; else field += c;
    } else if (c === '"') q = true;
    else if (c === ',') { row.push(field); field = ''; }
    else if (c === '\n' || c === '\r') { if (c === '\r' && text[i + 1] === '\n') i++; row.push(field); rows.push(row); row = []; field = ''; }
    else field += c;
  }
  if (field || row.length) { row.push(field); rows.push(row); }
  return rows;
}

function toTable(csvTexts) {
  const map = new Map();
  for (const text of csvTexts) {
    const rows = parseCsv(text);
    const head = rows[0].map((h) => h.trim().toLowerCase());
    const a = head.indexOf('assignment'), o = head.indexOf('organization name');
    if (a < 0 || o < 0) throw new Error('unexpected registry format');
    for (const r of rows.slice(1)) {
      const hex = String(r[a] || '').trim().toUpperCase();
      const name = String(r[o] || '').replace(/\s+/g, ' ').trim();
      if (/^[0-9A-F]{6}([0-9A-F]|[0-9A-F]{3})?$/.test(hex) && name) map.set(hex, name);
    }
  }
  return [...map].sort(([x], [y]) => (x < y ? -1 : 1)).map(([k, v]) => `${k}\t${v}`).join('\n') + '\n';
}

async function main() {
  if (process.argv.includes('--if-missing') && fs.existsSync(OUT)) return console.log(`${OUT} already exists`);
  const fromIdx = process.argv.indexOf('--from');
  const texts = [];
  for (const [url, name] of FILES) {
    if (fromIdx > 0) { texts.push(fs.readFileSync(path.join(process.argv[fromIdx + 1], name), 'utf8')); continue; }
    // The IEEE site refuses some non-browser clients; identify politely.
    const res = await fetch(url, { headers: { 'user-agent': 'Mozilla/5.0 (meshgate fetch-oui)', accept: 'text/csv,*/*' } });
    if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
    texts.push(await res.text());
  }
  const table = toTable(texts);
  const n = table.split('\n').length - 1;
  if (n < 1000 && fromIdx < 0) throw new Error(`only ${n} entries; the download looks incomplete`);
  fs.mkdirSync(path.dirname(OUT), { recursive: true });
  fs.writeFileSync(`${OUT}.tmp`, table);
  fs.renameSync(`${OUT}.tmp`, OUT);
  console.log(`saved ${n} manufacturer prefixes to ${OUT}`);
}

if (require.main === module) main().catch((e) => { console.error(`error: ${e.message}`); process.exit(1); });
module.exports = { parseCsv, toTable };
