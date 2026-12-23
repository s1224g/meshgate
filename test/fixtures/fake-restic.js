'use strict';
// A stand-in for restic that speaks restic's REST protocol to Meshgate, so tests
// exercise the real storage, auth and append-only rules. Not a real backup format.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const argv = process.argv.slice(2);
const cmd = argv[0];
const flag = (k) => { const i = argv.indexOf(k); return i > -1 ? argv[i + 1] : undefined; };
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
if (cmd === 'version') { console.log('restic 0.0.0-fake'); process.exit(0); }
const repoUrl = new URL((process.env.RESTIC_REPOSITORY || 'rest:http://none/').replace(/^rest:/, ''));
const auth = `Basic ${Buffer.from(`${decodeURIComponent(repoUrl.username)}:${decodeURIComponent(repoUrl.password)}`).toString('base64')}`;
const base = `${repoUrl.protocol}//${repoUrl.host}${repoUrl.pathname}`;
const call = (method, p, body, headers = {}) => fetch(base + p, { method, body, headers: { authorization: auth, ...headers } });
const out = (o) => process.stdout.write(`${JSON.stringify(o)}\n`);
const die = (msg, code = 1) => { process.stderr.write(`Fatal: ${msg}\n`); process.exit(code); };

async function snapshots() {
  const r = await call('GET', 'snapshots/', undefined, { accept: 'application/vnd.x.restic.rest.v2' });
  if (!r.ok) die(`list snapshots: ${r.status}`);
  const list = await r.json();
  const snaps = [];
  for (const { name } of list) snaps.push({ id: name, ...JSON.parse(await (await call('GET', `snapshots/${name}`)).text()) });
  return snaps.sort((a, b) => (a.time < b.time ? -1 : 1));
}
const find = async (id) => (await snapshots()).find((s) => s.id.startsWith(id)) || die(`no snapshot ${id}`);
async function blob(id) { const r = await call('GET', `data/${id}`); if (!r.ok) die(`read data: ${r.status}`); return Buffer.from(await r.arrayBuffer()); }

(async () => {
  if (cmd === 'version') return console.log('restic 0.0.0-fake');
  if (cmd === 'cat') {
    const r = await call('HEAD', 'config');
    if (r.status === 404) die('repository does not exist: unable to open config file', 10);
    if (!r.ok) die(`config: ${r.status}`);
    return console.log('{}');
  }
  if (cmd === 'init') {
    for (const [m, p, b] of [['POST', '?create=true'], ['POST', 'config', 'cfg'], ['POST', `keys/${sha(String(Math.random()))}`, 'key']]) {
      const r = await call(m, p, b); if (!r.ok) die(`init ${p}: ${r.status}`);
    }
    return console.log('created restic repository');
  }
  if (cmd === 'backup') {
    const paths = []; for (let i = 1; i < argv.length; i++) { if (argv[i].startsWith('--')) { if (!['--json', '--use-fs-snapshot'].includes(argv[i])) i++; continue; } paths.push(argv[i]); }
    if (paths.some((p) => p.includes('SLOWME'))) await new Promise((r) => setTimeout(r, 60_000)); // a long backup, to stop
    if (paths.some((p) => p.includes('FAILME'))) { out({ message_type: 'error', error: { message: 'access denied' }, during: 'scan' }); die('unable to back up', 1); }
    const files = {}; let added = 0, bytes = 0;
    const walk = (p) => { for (const e of fs.readdirSync(p, { withFileTypes: true })) { const f = path.join(p, e.name); if (e.isDirectory()) walk(f); else files[f] = fs.readFileSync(f); } };
    for (const p of paths) (fs.statSync(p).isDirectory() ? walk(p) : (files[p] = fs.readFileSync(p)));
    const index = {};
    for (const [f, buf] of Object.entries(files)) {
      const id = sha(buf); index[f] = { id, size: buf.length }; bytes += buf.length;
      const r = await call('POST', `data/${id}`, buf);
      if (r.ok) added += buf.length; else if (r.status !== 403) die(`upload: ${r.status}`); // 403 = already stored (append-only)
    }
    const snap = JSON.stringify({ time: new Date().toISOString().replace('Z', String(Math.floor(Math.random() * 1e6)).padStart(6, '0') + '-05:00'), paths, hostname: flag('--host'), tags: [flag('--tag')], files: index,
      summary: { total_files_processed: Object.keys(files).length, total_bytes_processed: bytes } });
    const sid = sha(snap);
    const r = await call('POST', `snapshots/${sid}`, snap); if (!r.ok) die(`snapshot: ${r.status}`);
    out({ message_type: 'status', percent_done: 1 });
    return out({ message_type: 'summary', files_new: Object.keys(files).length, files_changed: 0, data_added: added, total_files_processed: Object.keys(files).length, total_bytes_processed: bytes, snapshot_id: sid });
  }
  if (cmd === 'snapshots') return console.log(JSON.stringify((await snapshots()).map((s) => ({ id: s.id, short_id: s.id.slice(0, 8), time: s.time, paths: s.paths, hostname: s.hostname, tags: s.tags, summary: s.summary }))));
  if (cmd === 'ls') {
    const [snapId, dir] = argv.filter((a) => !a.startsWith('--')).slice(1);
    const s = await find(snapId);
    out({ struct_type: 'snapshot', id: s.id });
    const seen = new Set();
    for (const [f, info] of Object.entries(s.files)) {
      if (!f.startsWith(dir === '/' ? '/' : `${dir}/`)) continue;
      const rest = f.slice(dir === '/' ? 1 : dir.length + 1).split('/');
      const p = `${dir === '/' ? '' : dir}/${rest[0]}`;
      if (seen.has(p)) continue; seen.add(p);
      out(rest.length > 1 ? { struct_type: 'node', name: rest[0], type: 'dir', path: p } : { struct_type: 'node', name: rest[0], type: 'file', path: p, size: info.size, mtime: s.time });
    }
    return undefined;
  }
  if (cmd === 'dump') {
    const [snapId, file] = argv.filter((a) => !a.startsWith('--') && a !== 'zip').slice(1);
    const s = await find(snapId);
    const info = s.files[file] || die(`path ${file} not found in snapshot`);
    return process.stdout.write(await blob(info.id));
  }
  if (cmd === 'restore') {
    const [spec] = argv.filter((a) => !a.startsWith('--')).slice(1);
    const [snapId, sub] = spec.split(':');
    const target = flag('--target'); const include = flag('--include');
    const s = await find(snapId);
    let n = 0;
    for (const [f, info] of Object.entries(s.files)) {
      if (!f.startsWith(`${sub}/`)) continue;
      const rel = f.slice(sub.length);
      if (include && rel !== include) continue;
      const dest = path.join(target, rel); fs.mkdirSync(path.dirname(dest), { recursive: true }); fs.writeFileSync(dest, await blob(info.id)); n++;
    }
    return out({ message_type: 'summary', files_restored: n });
  }
  if (cmd === 'forget') {
    const keep = +flag('--keep-daily') || 1; const tag = flag('--tag');
    const snaps = (await snapshots()).filter((s) => (s.tags || []).includes(tag));
    for (const s of snaps.slice(0, Math.max(0, snaps.length - keep))) { const r = await call('DELETE', `snapshots/${s.id}`); if (!r.ok) die(`forget: ${r.status}`); }
    return undefined;
  }
  if (cmd === 'prune') return undefined;
  if (cmd === 'check') { // reads the snapshots through the REST backend; FAKE_RESTIC_CHECK_FAIL makes it report damage
    await snapshots();
    if (process.env.FAKE_RESTIC_CHECK_FAIL && fs.existsSync(process.env.FAKE_RESTIC_CHECK_FAIL)) die('repository contains errors');
    return console.log('no errors were found');
  }
  die(`fake restic: unknown command ${cmd}`);
})().catch((e) => die(e.message));
