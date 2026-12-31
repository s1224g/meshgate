'use strict';
// Patch Management: Windows Update and third-party apps (winget) on Windows devices with the agent.
// The agent scans and installs; the server keeps what each device is missing, queues jobs and holds the
// per-organization automatic schedule (which the agent runs in the device's own local time).

const CATEGORIES = ['security', 'critical', 'definitions', 'updates', 'drivers', 'features', 'other'];
const CAT_LABEL = { security: 'Security', critical: 'Critical', definitions: 'Definitions', updates: 'Updates', drivers: 'Drivers', features: 'Feature packs', other: 'Other' };
const REBOOT = ['never', 'if_needed', 'always'];
const SCAN_EVERY_HOURS = 6;
const MIN_AGENT = '1.2.0';

// Windows Update categories (by name) → ours.
function categoryOf(names = []) {
  const n = names.map((x) => String(x).toLowerCase());
  if (n.some((x) => x.includes('security'))) return 'security';
  if (n.some((x) => x.includes('critical'))) return 'critical';
  if (n.some((x) => x.includes('definition'))) return 'definitions';
  if (n.some((x) => x.includes('driver'))) return 'drivers';
  if (n.some((x) => x.includes('feature') || x.includes('upgrade'))) return 'features';
  if (n.some((x) => x.includes('update') || x.includes('rollup') || x.includes('service pack'))) return 'updates';
  return 'other';
}
const newer = (a, b) => { // a >= b, for dotted versions
  const pa = String(a || '0').split('.').map((x) => parseInt(x, 10) || 0), pb = String(b).split('.').map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) { if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) > (pb[i] || 0); }
  return true;
};

function install(deps) {
  const { route, db, requireRole, requireUser, providerId, providerRole, HttpError, bad, audit, nodeAuth, bus, U, ONLINE_MS } = deps;
  const str = (v, n) => String(v ?? '').trim().slice(0, n);

  // ---------- policy ----------
  const DEFAULT_POLICY = { enabled: false, days: [3], at: '03:00', categories: ['security', 'critical', 'definitions'], apps: false, reboot: 'if_needed' };
  function policyOf(tid) {
    const r = db.get('SELECT * FROM patch_policies WHERE tenant_id = ?', tid);
    if (!r) return { ...DEFAULT_POLICY };
    return { enabled: !!r.enabled, days: JSON.parse(r.days), at: r.at, categories: JSON.parse(r.categories), apps: !!r.apps, reboot: r.reboot, updatedBy: r.updated_by, updatedAt: r.updated_at };
  }
  function readPolicy(b, cur) {
    const p = { ...cur };
    if (b.enabled !== undefined) p.enabled = !!b.enabled;
    if (b.days !== undefined) {
      if (!Array.isArray(b.days) || !b.days.length || b.days.some((d) => !Number.isInteger(d) || d < 0 || d > 6)) throw bad('choose at least one day');
      p.days = [...new Set(b.days)].sort();
    }
    if (b.at !== undefined) { if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(String(b.at))) throw bad('time must look like 03:00'); p.at = String(b.at); }
    if (b.categories !== undefined) {
      if (!Array.isArray(b.categories) || b.categories.some((c) => !CATEGORIES.includes(c))) throw bad('unknown update category');
      p.categories = [...new Set(b.categories)];
    }
    if (b.apps !== undefined) p.apps = !!b.apps;
    if (b.reboot !== undefined) { if (!REBOOT.includes(b.reboot)) throw bad('reboot must be never, if_needed or always'); p.reboot = b.reboot; }
    if (p.enabled && !p.categories.length && !p.apps) throw bad('choose what to install automatically');
    return p;
  }

  // ---------- what a device looks like here ----------
  const isWindows = (n) => /windows/i.test(n.os || '');
  // PC, server, Mac or Linux, from the OS name.
  const typeOf = (os) => { const o = String(os || ''); return /windows/i.test(o) ? (/server/i.test(o) ? 'server' : 'pc') : /mac|darwin|os x/i.test(o) ? 'mac' : /linux|ubuntu|debian|centos|fedora|red ?hat|rhel|suse|alpine|rocky|alma|arch/i.test(o) ? 'linux' : 'other'; };
  function deviceRow(n, tenantName) {
    const st = db.get('SELECT * FROM patch_state WHERE node_id = ?', n.id);
    const counts = Object.fromEntries([...CATEGORIES, 'apps'].map((k) => [k, 0]));
    for (const r of db.all('SELECT kind, category, COUNT(*) AS c FROM patch_items WHERE node_id = ? GROUP BY kind, category', n.id)) {
      if (r.kind === 'app') counts.apps += r.c; else counts[r.category] = (counts[r.category] || 0) + r.c;
    }
    const os = CATEGORIES.reduce((a, k) => a + counts[k], 0);
    const job = db.get("SELECT id, kind, status, created_at FROM patch_jobs WHERE node_id = ? AND status IN ('queued','sent','running') ORDER BY created_at DESC LIMIT 1", n.id);
    const last = db.get("SELECT kind, status, message, result, finished_at FROM patch_jobs WHERE node_id = ? AND kind != 'scan' AND finished_at IS NOT NULL ORDER BY finished_at DESC LIMIT 1", n.id);
    // Failed: what the last install could not install and the device is still missing.
    let failed = [];
    try {
      const f = (JSON.parse(last?.result || '{}').failed || []).map((x) => x.title);
      if (f.length) { const still = new Set(db.all("SELECT title FROM patch_items WHERE node_id = ? AND kind = 'os'", n.id).map((r) => r.title)); failed = f.filter((t) => still.has(t)); }
    } catch { failed = []; }
    const supported = !!n.managed && isWindows(n);
    const oldAgent = supported && n.agent_version && !newer(n.agent_version, MIN_AGENT);
    const status = !supported ? 'unsupported' : oldAgent ? 'old_agent' : !st?.scanned_at ? 'not_scanned'
      : st.os_error && !os ? 'error' : counts.security + counts.critical ? 'critical' : os + counts.apps ? 'missing' : 'ok';
    return {
      id: n.id, name: n.name, os: n.os, online: !!n.last_seen && U.now() - n.last_seen < ONLINE_MS, lastSeen: n.last_seen, agentVersion: n.agent_version,
      tenantId: n.tenant_id, customer: tenantName, type: typeOf(n.os), status, counts, missing: os, apps: counts.apps, failed,
      scannedAt: st?.scanned_at || null, rebootPending: !!st?.reboot_pending, lastInstallAt: st?.last_install_at || null,
      osError: st?.os_error || '', appsError: st?.apps_error || '', appsSupported: !!st?.apps_supported,
      profile: (() => { const pf = supported ? profileFor(n) : null; return pf ? { id: pf.id, name: pf.name } : null; })(),
      job: job ? { id: job.id, kind: job.kind, status: job.status, at: job.created_at } : null,
      lastJob: last ? { kind: last.kind, status: last.status, message: last.message, at: last.finished_at } : null,
    };
  }
  const nodesOf = (tid) => db.all('SELECT id, name, os, managed, agent_version, last_seen, tenant_id FROM nodes WHERE tenant_id = ? AND disabled = 0 AND id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL) ORDER BY name', tid);
  const publicJob = (j) => ({ id: j.id, tenantId: j.tenant_id, nodeId: j.node_id, machine: j.node_name, kind: j.kind, status: j.status, request: JSON.parse(j.request), result: JSON.parse(j.result),
    message: j.message, requestedBy: j.requested_by, createdAt: j.created_at, startedAt: j.started_at, finishedAt: j.finished_at });
  const jobsOf = (where, ...args) => db.all(`SELECT * FROM patch_jobs WHERE ${where} ORDER BY created_at DESC LIMIT 100`, ...args).map(publicJob);
  const isStaff = (u) => !!u.is_superadmin || !!providerRole(u);
  // Every missing OS patch, with the devices missing it (for "Top missing OS patches").
  function patchList(ids) {
    const m = new Map();
    for (let i = 0; i < ids.length; i += 400) {
      const part = ids.slice(i, i + 400);
      for (const r of db.all(`SELECT key, title, kb, category, node_id FROM patch_items WHERE kind = 'os' AND node_id IN (${part.map(() => '?').join(',')})`, ...part)) {
        const x = m.get(r.key) || { key: r.key, title: r.title, kb: r.kb, category: r.category, nodes: [] };
        x.nodes.push(r.node_id); m.set(r.key, x);
      }
    }
    return [...m.values()];
  }

  route('GET', '/api/t/:tid/patches', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    const t = db.get('SELECT name FROM tenants WHERE id = ?', p.tid);
    const devices = nodesOf(p.tid).map((n) => deviceRow(n, t.name));
    return { devices, patches: patchList(devices.map((x) => x.id)), policy: policyOf(p.tid), jobs: jobsOf('tenant_id = ?', p.tid), categories: CAT_LABEL, minAgent: MIN_AGENT };
  });
  // Every organization (provider staff).
  route('GET', '/api/provider/patches', ({ req }) => {
    const u = requireUser(req);
    if (!isStaff(u)) throw new HttpError(403, 'provider staff only');
    const tenants = db.all('SELECT id, name FROM tenants ORDER BY name');
    const devices = tenants.flatMap((t) => nodesOf(t.id).map((n) => deviceRow(n, t.name)));
    return {
      devices, patches: patchList(devices.map((x) => x.id)),
      policies: tenants.map((t) => ({ tenantId: t.id, customer: t.name, provider: t.id === providerId(), ...policyOf(t.id) })),
      jobs: jobsOf('1 = 1'), categories: CAT_LABEL, minAgent: MIN_AGENT,
    };
  });
  route('GET', '/api/t/:tid/patches/devices/:nid', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    const n = db.get('SELECT id, name, os, managed, agent_version, last_seen, tenant_id FROM nodes WHERE id = ? AND tenant_id = ?', p.nid, p.tid);
    if (!n) throw new HttpError(404, 'device not found');
    const items = db.all('SELECT * FROM patch_items WHERE node_id = ? ORDER BY kind DESC, category, title', n.id).map((r) => ({
      kind: r.kind, key: r.key, title: r.title, kb: r.kb, category: r.category, severity: r.severity, size: r.size, version: r.version, available: r.available,
      reboot: !!r.reboot, releasedAt: r.released_at, firstSeen: r.first_seen,
    }));
    return { device: deviceRow(n, db.get('SELECT name FROM tenants WHERE id = ?', p.tid).name), items, jobs: jobsOf('node_id = ?', n.id), categories: CAT_LABEL };
  });

  // ---------- actions ----------
  function targets(tid, ids) {
    if (!Array.isArray(ids) || !ids.length) throw bad('choose at least one device');
    return ids.map((id) => {
      const n = db.get('SELECT * FROM nodes WHERE id = ? AND tenant_id = ?', String(id), tid);
      if (!n) throw new HttpError(404, 'device not found');
      return n;
    });
  }
  function queue(n, kind, request, by) {
    // One waiting job of a kind per device is enough.
    const dup = db.get("SELECT id FROM patch_jobs WHERE node_id = ? AND kind = ? AND status = 'queued'", n.id, kind);
    if (dup && kind === 'scan') return dup.id;
    const id = U.id('pjb');
    db.run('INSERT INTO patch_jobs (id, tenant_id, node_id, node_name, kind, status, request, requested_by, created_at) VALUES (?,?,?,?,?,?,?,?,?)',
      id, n.tenant_id, n.id, n.name, kind, 'queued', JSON.stringify(request), by, U.now());
    bus.emit(`patch:${n.id}`);
    return id;
  }
  const skipReason = (n) => (!n.managed ? 'no agent' : !isWindows(n) ? 'not Windows' : n.agent_version && !newer(n.agent_version, MIN_AGENT) ? `agent ${n.agent_version} is too old` : '');

  route('POST', '/api/t/:tid/patches/scan', ({ req, p, body }) => {
    requireRole(req, p.tid, 'admin');
    const started = [], skipped = [];
    for (const n of targets(p.tid, body.nodeIds)) {
      const why = skipReason(n);
      if (why) { skipped.push({ name: n.name, reason: why }); continue; }
      queue(n, 'scan', {}, req.user.email); started.push(n.name);
    }
    return { started, skipped };
  });

  // Install: chosen updates per device, or "everything in these categories" (+ apps) on each device.
  route('POST', '/api/t/:tid/patches/install', ({ req, p, body }) => {
    requireRole(req, p.tid, 'admin');
    const reboot = body.reboot === undefined ? 'if_needed' : body.reboot;
    if (!REBOOT.includes(reboot)) throw bad('reboot must be never, if_needed or always');
    const cats = body.categories === undefined ? null : body.categories;
    if (cats && (!Array.isArray(cats) || cats.some((c) => !CATEGORIES.includes(c)))) throw bad('unknown update category');
    const started = [], skipped = [];
    for (const n of targets(p.tid, body.nodeIds)) {
      const why = skipReason(n);
      if (why) { skipped.push({ name: n.name, reason: why }); continue; }
      let os, apps;
      const pick = body.items?.[n.id];
      if (pick) {
        const have = new Set(db.all('SELECT kind, key FROM patch_items WHERE node_id = ?', n.id).map((r) => `${r.kind}:${r.key}`));
        os = (pick.os || []).map(String).filter((k) => have.has(`os:${k}`));
        apps = (pick.apps || []).map(String).filter((k) => have.has(`app:${k}`));
      } else {
        os = cats ? db.all(`SELECT key FROM patch_items WHERE node_id = ? AND kind = 'os' AND category IN (${cats.map(() => '?').join(',') || "''"})`, n.id, ...cats).map((r) => r.key) : [];
        apps = body.apps ? db.all("SELECT key FROM patch_items WHERE node_id = ? AND kind = 'app'", n.id).map((r) => r.key) : [];
      }
      if (!os.length && !apps.length) { skipped.push({ name: n.name, reason: 'nothing to install' }); continue; }
      const titles = db.all(`SELECT kind, key, title FROM patch_items WHERE node_id = ?`, n.id);
      const name = (kind, k) => titles.find((x) => x.kind === kind && x.key === k)?.title || k;
      queue(n, 'install', { os, apps, reboot, titles: { os: os.map((k) => name('os', k)), apps: apps.map((k) => name('app', k)) } }, req.user.email);
      started.push(n.name);
    }
    audit(p.tid, req.user.email, 'patch.install', started.join(', ') || '-', { reboot, skipped: skipped.length });
    return { started, skipped };
  });

  route('PUT', '/api/t/:tid/patches/policy', ({ req, p, body }) => {
    requireRole(req, p.tid, 'admin');
    const v = readPolicy(body, policyOf(p.tid));
    db.run(`INSERT INTO patch_policies (tenant_id, enabled, days, at, categories, apps, reboot, updated_by, updated_at) VALUES (?,?,?,?,?,?,?,?,?)
      ON CONFLICT(tenant_id) DO UPDATE SET enabled = excluded.enabled, days = excluded.days, at = excluded.at, categories = excluded.categories,
      apps = excluded.apps, reboot = excluded.reboot, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
    p.tid, v.enabled ? 1 : 0, JSON.stringify(v.days), v.at, JSON.stringify(v.categories), v.apps ? 1 : 0, v.reboot, req.user.email, U.now());
    audit(p.tid, req.user.email, 'patch.policy', v.enabled ? 'automatic patching on' : 'automatic patching off', v);
    for (const n of nodesOf(p.tid)) bus.emit(`patch:${n.id}`);
    return policyOf(p.tid);
  });

  // ---------- patch profiles: targets, a maintenance window, approval rules ----------
  // The server starts automatic installs (not each computer on its own): when a profile's window opens it sends each
  // computer it covers the missing updates that pass the profile's rules. What a computer hasn't picked up by the end
  // of the window is dropped, so nothing installs or restarts outside it.
  const TYPES = { server: 'Windows servers', pc: 'Windows workstations' };
  const DEFAULT_TZ = 'America/New_York';
  const validTz = (tz) => { try { new Intl.DateTimeFormat('en-US', { timeZone: tz }); return true; } catch { return false; } };
  const hm = (v) => { const [h, m] = String(v).split(':').map(Number); return h * 60 + m; };
  function local(ms, tz) {
    const f = new Intl.DateTimeFormat('en-US', { timeZone: tz, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', weekday: 'short' });
    const o = Object.fromEntries(f.formatToParts(new Date(ms)).map((x) => [x.type, x.value]));
    return { date: `${o.year}-${o.month}-${o.day}`, mins: +o.hour * 60 + +o.minute, dow: ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'].indexOf(o.weekday) };
  }
  // The window open at `ms` ("2026-12-30" = the day it started), or null. A window can run past midnight (22:00 to 04:00).
  // Weekly, or monthly on some weeks of the month (weeks: 1–4, -1 = the last; "1st Tuesday" = days [2], weeks [1]).
  function dayOk(w, l) {
    if (!w.days.includes(l.dow)) return false;
    if (!w.weeks?.length) return true;
    const [y, m, d] = l.date.split('-').map(Number);
    const inMonth = new Date(Date.UTC(y, m, 0)).getUTCDate();
    return w.weeks.includes(Math.ceil(d / 7)) || (w.weeks.includes(-1) && d + 7 > inMonth);
  }
  function openWindow(w, ms) {
    const l = local(ms, w.tz), f = hm(w.from), t = hm(w.to);
    if (f < t) return dayOk(w, l) && l.mins >= f && l.mins < t ? l.date : null;
    if (l.mins >= f && dayOk(w, l)) return l.date;
    if (l.mins < t) { const y = local(ms - 86400_000, w.tz); return dayOk(w, y) ? y.date : null; }
    return null;
  }
  const publicProfile = (r) => ({
    id: r.id, name: r.name, enabled: !!r.enabled, priority: r.priority, targets: JSON.parse(r.targets), window: JSON.parse(r.win), install: JSON.parse(r.install),
    approval: { deferDays: 0, block: [], ...JSON.parse(r.approval || '{}') }, reboot: r.reboot, createdBy: r.created_by, createdAt: r.created_at, updatedAt: r.updated_at,
  });
  const profiles = () => db.all('SELECT * FROM patch_profiles ORDER BY priority, name COLLATE NOCASE').map(publicProfile);
  function covers(pf, n) {
    if (db.get('SELECT 1 FROM node_unmanaged WHERE node_id = ?', n.id)) return false; // not managed: no patching
    const t = pf.targets;
    if ((t.exclude || []).includes(n.id)) return false;
    if ((t.include || []).includes(n.id)) return true;
    if (!t.all && !(t.customers || []).includes(n.tenant_id)) return false;
    return !(t.types || []).length || t.types.includes(typeOf(n.os));
  }
  // The profile a device follows: the first one that is on and covers it.
  const profileFor = (n, list = profiles()) => list.find((pf) => pf.enabled && covers(pf, n)) || null;
  // Block entries: a KB number ("KB5034441" or "5034441"), an app's ID ("Google.Chrome"), or words in the title ("Feature update").
  function blocked(pf, i) {
    for (const raw of pf.approval.block || []) {
      const b = String(raw).trim().toLowerCase();
      if (!b) continue;
      const kb = /^(kb)?(\d{6,8})$/.exec(b);
      if (kb) { if (String(i.kb || '').toLowerCase().replace(/^kb/, '') === kb[2] || String(i.title).toLowerCase().includes(`kb${kb[2]}`)) return true; continue; }
      if (String(i.key).toLowerCase() === b || String(i.title).toLowerCase().includes(b)) return true;
    }
    return false;
  }
  // What a profile would install on a device now, and what its rules hold back.
  function pick(pf, n, now = U.now()) {
    const items = db.all('SELECT * FROM patch_items WHERE node_id = ?', n.id);
    const ok = { os: [], apps: [] }, held = [];
    const cutoff = now - (pf.approval.deferDays || 0) * 86400_000;
    for (const i of items) {
      const wanted = i.kind === 'os' ? pf.install.categories.includes(i.category) : pf.install.apps;
      if (!wanted) continue;
      if (blocked(pf, i)) { held.push({ title: i.title, why: 'blocked' }); continue; }
      if ((i.released_at || i.first_seen) > cutoff) { held.push({ title: i.title, why: `waiting ${pf.approval.deferDays} days after release` }); continue; }
      (i.kind === 'os' ? ok.os : ok.apps).push(i);
    }
    return { ok, held };
  }
  function readProfile(b, cur) {
    const has = (k) => b[k] !== undefined;
    const v = cur ? { ...cur } : { enabled: true, priority: 100, targets: { all: false, customers: [], types: [], include: [], exclude: [] },
      window: { days: [6], from: '01:00', to: '05:00', tz: DEFAULT_TZ }, install: { categories: ['security', 'critical', 'definitions'], apps: false }, approval: { deferDays: 0, block: [] }, reboot: 'if_needed' };
    if (has('name')) v.name = str(b.name, 120);
    if (!v.name) throw bad('give the profile a name, e.g. "Servers: Sunday night"');
    if (has('enabled')) v.enabled = !!b.enabled;
    if (has('priority')) { const n = Number(b.priority); if (!Number.isInteger(n) || n < 1 || n > 9999) throw bad('priority is a whole number from 1 to 9999'); v.priority = n; }
    if (has('targets')) {
      const t = b.targets || {};
      const ids = (a, sql) => [...new Set((Array.isArray(a) ? a : []).map(String))].filter((id) => db.get(sql, id));
      v.targets = {
        all: !!t.all, customers: t.all ? [] : ids(t.customers, 'SELECT 1 FROM tenants WHERE id = ?'),
        types: [...new Set((Array.isArray(t.types) ? t.types : []).filter((x) => TYPES[x]))],
        include: ids(t.include, 'SELECT 1 FROM nodes WHERE id = ?'), exclude: ids(t.exclude, 'SELECT 1 FROM nodes WHERE id = ?'),
      };
      if (!v.targets.all && !v.targets.customers.length && !v.targets.include.length) throw bad('choose which customers (or devices) it covers');
    }
    if (has('window')) {
      const w = b.window || {};
      const days = [...new Set((Array.isArray(w.days) ? w.days : []).map(Number))].filter((d) => Number.isInteger(d) && d >= 0 && d <= 6).sort();
      if (!days.length) throw bad('choose at least one day for the maintenance window');
      for (const k of ['from', 'to']) if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(String(w[k]))) throw bad('window times must look like 01:00');
      if (w.from === w.to) throw bad('the window has to start and end at different times');
      const tz = String(w.tz || DEFAULT_TZ);
      if (!validTz(tz)) throw bad('unknown time zone');
      const weeks = [...new Set((Array.isArray(w.weeks) ? w.weeks : []).map(Number))].filter((x) => [1, 2, 3, 4, -1].includes(x)).sort((a, b) => (a === -1) - (b === -1) || a - b);
      v.window = { days, from: String(w.from), to: String(w.to), tz, ...(weeks.length ? { weeks } : {}) };
    }
    if (has('install')) {
      const i = b.install || {};
      const cats = [...new Set(Array.isArray(i.categories) ? i.categories : [])];
      if (cats.some((c) => !CATEGORIES.includes(c))) throw bad('unknown update category');
      v.install = { categories: cats, apps: !!i.apps };
    }
    if (!v.install.categories.length && !v.install.apps) throw bad('choose what to install');
    if (has('approval')) {
      const a = b.approval || {};
      const d = a.deferDays === '' || a.deferDays == null ? 0 : Number(a.deferDays);
      if (!Number.isInteger(d) || d < 0 || d > 90) throw bad('wait 0 to 90 days after release');
      const block = (Array.isArray(a.block) ? a.block : String(a.block || '').split(/[\n,;]+/)).map((x) => str(x, 120)).filter(Boolean).slice(0, 100);
      v.approval = { deferDays: d, block: [...new Set(block)] };
    }
    if (has('reboot')) { if (!REBOOT.includes(b.reboot)) throw bad('restart must be never, if_needed or always'); v.reboot = b.reboot; }
    return v;
  }
  const saveProfile = (id, v, by) => {
    const now = U.now();
    if (db.get('SELECT 1 FROM patch_profiles WHERE id = ?', id)) {
      db.run('UPDATE patch_profiles SET name = ?, enabled = ?, priority = ?, targets = ?, win = ?, install = ?, approval = ?, reboot = ?, updated_at = ? WHERE id = ?',
        v.name, v.enabled ? 1 : 0, v.priority, JSON.stringify(v.targets), JSON.stringify(v.window), JSON.stringify(v.install), JSON.stringify(v.approval), v.reboot, now, id);
    } else {
      db.run('INSERT INTO patch_profiles (id, name, enabled, priority, targets, win, install, approval, reboot, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
        id, v.name, v.enabled ? 1 : 0, v.priority, JSON.stringify(v.targets), JSON.stringify(v.window), JSON.stringify(v.install), JSON.stringify(v.approval), v.reboot, by, now, now);
    }
  };
  // Once: each customer's old automatic patching (computers on their own schedule) becomes a profile.
  if (!db.get("SELECT 1 FROM platform_settings WHERE key = 'patch_profiles_from_policies'")) {
    db.tx(() => {
      for (const r of db.all('SELECT p.*, t.name AS customer FROM patch_policies p JOIN tenants t ON t.id = p.tenant_id WHERE p.enabled = 1')) {
        const from = r.at, to = (() => { const m = (hm(r.at) + 180) % 1440; return `${String(Math.floor(m / 60)).padStart(2, '0')}:${String(m % 60).padStart(2, '0')}`; })();
        saveProfile(U.id('ppf'), { name: `${r.customer}: automatic patching`, enabled: true, priority: 100, targets: { all: false, customers: [r.tenant_id], types: [], include: [], exclude: [] },
          window: { days: JSON.parse(r.days), from, to, tz: DEFAULT_TZ }, install: { categories: JSON.parse(r.categories), apps: !!r.apps }, approval: { deferDays: 0, block: [] }, reboot: r.reboot }, 'moved from automatic patching');
      }
      db.run("INSERT INTO platform_settings (key, value) VALUES ('patch_profiles_from_policies', ?)", String(U.now()));
    });
  }
  const requireStaff = (req) => { const u = requireUser(req); if (!isStaff(u)) throw new HttpError(403, 'only technicians manage patch profiles'); return u; };
  const devicesAll = () => db.all('SELECT id, name, os, managed, agent_version, last_seen, tenant_id FROM nodes WHERE disabled = 0 AND id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL)');
  function withCoverage(list) {
    const devs = devicesAll().filter((n) => isWindows(n));
    return list.map((pf) => ({ ...pf, devices: devs.filter((n) => profileFor(n, list)?.id === pf.id).length }));
  }
  route('GET', '/api/patches/profiles', ({ req }) => {
    requireStaff(req);
    const list = profiles();
    return { profiles: withCoverage(list), types: TYPES, categories: CAT_LABEL, uncovered: devicesAll().filter((n) => isWindows(n) && !profileFor(n, list)).length };
  });
  route('POST', '/api/patches/profiles', ({ req, body }) => {
    const u = requireStaff(req);
    const v = readProfile({ targets: {}, ...body }, null);
    const id = U.id('ppf');
    saveProfile(id, v, u.email);
    audit(providerId() || '', u.email, 'patch.profile', v.name, 'created');
    return publicProfile(db.get('SELECT * FROM patch_profiles WHERE id = ?', id));
  });
  const getProfile = (id) => { const r = db.get('SELECT * FROM patch_profiles WHERE id = ?', id); if (!r) throw new HttpError(404, 'profile not found'); return publicProfile(r); };
  route('PATCH', '/api/patches/profiles/:id', ({ req, p, body }) => {
    const u = requireStaff(req);
    const cur = getProfile(p.id);
    const v = readProfile(body, cur);
    saveProfile(cur.id, v, u.email);
    audit(providerId() || '', u.email, 'patch.profile', v.name, 'changed');
    return getProfile(cur.id);
  });
  route('DELETE', '/api/patches/profiles/:id', ({ req, p }) => {
    const u = requireStaff(req);
    const cur = getProfile(p.id);
    db.run('DELETE FROM patch_profiles WHERE id = ?', cur.id);
    db.run('DELETE FROM patch_profile_runs WHERE profile_id = ?', cur.id);
    audit(providerId() || '', u.email, 'patch.profile', cur.name, 'deleted');
    return { ok: true };
  });
  // Which devices it covers and what it would install on each right now (and what its rules hold back).
  route('GET', '/api/patches/profiles/:id/preview', ({ req, p }) => {
    requireStaff(req);
    const pf = getProfile(p.id), list = profiles();
    const names = Object.fromEntries(db.all('SELECT id, name FROM tenants').map((t) => [t.id, t.name]));
    const rows = devicesAll().filter((n) => isWindows(n) && covers(pf, n)).map((n) => {
      const follows = profileFor(n, list);
      const { ok, held } = pick(pf, n);
      return { id: n.id, name: n.name, customer: names[n.tenant_id], type: typeOf(n.os), follows: follows ? { id: follows.id, name: follows.name } : null,
        install: [...ok.os, ...ok.apps].map((i) => i.title), held, skip: skipReason(n) };
    });
    return { profile: pf, devices: rows, next: nextWindow(pf) };
  });
  function nextWindow(pf, from = U.now()) {
    if (!pf.enabled) return null;
    // Find it roughly (15-minute steps), then the exact minute it opens.
    for (let t = Math.ceil(from / 60_000) * 60_000; t < from + 8 * 86400_000; t += 15 * 60_000) {
      if (!openWindow(pf.window, t) || openWindow(pf.window, t - 15 * 60_000)) continue;
      let x = t;
      while (x - 60_000 > from && openWindow(pf.window, x - 60_000)) x -= 60_000;
      return x;
    }
    return openWindow(pf.window, from) ? from : null;
  }

  // Every minute: start windows that just opened; drop what is left when a window closes.
  function profileTick(ms = U.now()) {
    const list = profiles();
    for (const pf of list) {
      const key = pf.enabled ? openWindow(pf.window, ms) : null;
      // Close earlier windows of this profile.
      for (const r of db.all('SELECT * FROM patch_profile_runs WHERE profile_id = ? AND ended = 0 AND win_key != ?', pf.id, key || '')) {
        for (const j of db.all("SELECT id, request FROM patch_jobs WHERE kind = 'auto' AND status = 'queued'")) {
          const q = JSON.parse(j.request);
          if (q.profileId === pf.id && q.window === r.win_key) db.run("UPDATE patch_jobs SET status = 'missed', message = 'The computer was offline for the whole maintenance window', finished_at = ? WHERE id = ?", ms, j.id);
        }
        db.run('UPDATE patch_profile_runs SET ended = 1 WHERE profile_id = ? AND win_key = ?', pf.id, r.win_key);
      }
      if (!key || db.get('SELECT 1 FROM patch_profile_runs WHERE profile_id = ? AND win_key = ?', pf.id, key)) continue;
      let queued = 0;
      db.tx(() => {
        db.run('INSERT INTO patch_profile_runs (profile_id, win_key, started_at) VALUES (?,?,?)', pf.id, key, ms);
        for (const n of devicesAll()) {
          if (!isWindows(n) || !n.managed || skipReason(n) || profileFor(n, list)?.id !== pf.id) continue;
          if (db.get("SELECT 1 FROM patch_jobs WHERE node_id = ? AND kind IN ('install','auto') AND status IN ('queued','sent','running')", n.id)) continue;
          const { ok } = pick(pf, n, ms);
          if (!ok.os.length && !ok.apps.length) continue;
          queue(n, 'auto', { os: ok.os.map((i) => i.key), apps: ok.apps.map((i) => i.key), reboot: pf.reboot, profileId: pf.id, profile: pf.name, window: key,
            titles: { os: ok.os.map((i) => i.title), apps: ok.apps.map((i) => i.title) } }, `profile: ${pf.name}`);
          queued++;
        }
        db.run('UPDATE patch_profile_runs SET queued = ? WHERE profile_id = ? AND win_key = ?', queued, pf.id, key);
      });
    }
  }
  const profileTimer = setInterval(() => { try { profileTick(); } catch (e) { console.error('patch profiles:', e.message); } }, 60_000);
  profileTimer.unref?.();

  // ---------- the agent ----------
  // Automatic installs come from patch profiles (above), so computers don't patch on their own schedule any more.
  const agentConfig = () => ({ policy: { ...DEFAULT_POLICY, enabled: false }, scanEveryHours: SCAN_EVERY_HOURS });
  const hashOf = (c) => require('node:crypto').createHash('sha256').update(JSON.stringify(c)).digest('hex').slice(0, 16);
  function takeJobs(n) {
    const list = db.all("SELECT * FROM patch_jobs WHERE node_id = ? AND status = 'queued' ORDER BY created_at", n.id);
    for (const j of list) db.run("UPDATE patch_jobs SET status = 'sent' WHERE id = ?", j.id);
    return list.map((j) => ({ id: j.id, kind: j.kind, ...JSON.parse(j.request), requestedBy: j.requested_by }));
  }
  route('POST', '/api/agent/v1/patch/poll', async ({ req, res, body }) => {
    const n = nodeAuth(req);
    // A job that went out but never came back (agent restarted): send it again.
    db.run("UPDATE patch_jobs SET status = 'queued' WHERE node_id = ? AND status = 'sent' AND created_at < ?", n.id, U.now() - 6 * 3600_000);
    let config = agentConfig(n);
    const pending = () => !!db.get("SELECT 1 FROM patch_jobs WHERE node_id = ? AND status = 'queued'", n.id);
    if (pending() || body.hash !== hashOf(config)) return { hash: hashOf(config), config, jobs: takeJobs(n) };
    await new Promise((resolve) => {
      const ev = `patch:${n.id}`;
      const done = () => { clearTimeout(timer); bus.off(ev, done); res.off('close', done); resolve(); };
      const timer = setTimeout(done, deps.POLL_WAIT_MS || 25_000);
      bus.on(ev, done);
      res.on('close', done);
    });
    if (res.destroyed) return undefined;
    config = agentConfig(n);
    return { hash: hashOf(config), config, jobs: takeJobs(n) };
  });

  // A scan: replaces what the device is missing.
  route('POST', '/api/agent/v1/patch/report', ({ req, body }) => {
    const n = nodeAuth(req);
    const now = U.now();
    const osIn = body.os || {}, appsIn = body.apps || {};
    const before = new Map(db.all('SELECT kind, key, first_seen FROM patch_items WHERE node_id = ?', n.id).map((r) => [`${r.kind}:${r.key}`, r.first_seen]));
    db.tx(() => {
      if (!osIn.error) db.run("DELETE FROM patch_items WHERE node_id = ? AND kind = 'os'", n.id);
      if (!appsIn.error && appsIn.supported) db.run("DELETE FROM patch_items WHERE node_id = ? AND kind = 'app'", n.id);
      const add = (kind, it) => db.run(`INSERT OR REPLACE INTO patch_items (node_id, kind, key, title, kb, category, severity, size, version, available, reboot, released_at, first_seen)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`, n.id, kind, str(it.key, 200), str(it.title, 300) || str(it.key, 200), str(it.kb, 60), kind === 'app' ? 'app' : categoryOf(it.categories),
      str(it.severity, 30), Number.isFinite(+it.size) ? Math.round(+it.size) : null, str(it.version, 60), str(it.available, 60), it.reboot ? 1 : 0,
      Number.isFinite(+it.releasedAt) && +it.releasedAt > 0 ? Math.round(+it.releasedAt) : null, before.get(`${kind}:${str(it.key, 200)}`) || now);
      if (!osIn.error) for (const it of (osIn.updates || []).slice(0, 500)) if (it?.key) add('os', it);
      if (!appsIn.error && appsIn.supported) for (const it of (appsIn.items || []).slice(0, 500)) if (it?.key) add('app', it);
      db.run(`INSERT INTO patch_state (node_id, tenant_id, scanned_at, reboot_pending, last_install_at, os_error, apps_error, apps_supported) VALUES (?,?,?,?,?,?,?,?)
        ON CONFLICT(node_id) DO UPDATE SET scanned_at = excluded.scanned_at, reboot_pending = excluded.reboot_pending,
        last_install_at = COALESCE(excluded.last_install_at, patch_state.last_install_at), os_error = excluded.os_error, apps_error = excluded.apps_error, apps_supported = excluded.apps_supported`,
      n.id, n.tenant_id, now, osIn.rebootPending ? 1 : 0, Number.isFinite(+osIn.lastInstallAt) && +osIn.lastInstallAt > 0 ? Math.round(+osIn.lastInstallAt) : null,
      str(osIn.error, 500), str(appsIn.error, 500), appsIn.supported ? 1 : 0);
      if (body.jobId) db.run("UPDATE patch_jobs SET status = ?, finished_at = ?, message = ? WHERE id = ? AND node_id = ? AND kind = 'scan'",
        osIn.error ? 'failed' : 'success', now, osIn.error ? str(osIn.error, 300) : '', String(body.jobId), n.id);
    });
    return { ok: true };
  });

  // An install (asked for, or automatic): started, then its result.
  route('POST', '/api/agent/v1/patch/job', ({ req, body }) => {
    const n = nodeAuth(req);
    const now = U.now();
    let id = body.jobId ? String(body.jobId) : null;
    if (!id) { // automatic: the agent starts it on its own
      id = U.id('pjb');
      db.run('INSERT INTO patch_jobs (id, tenant_id, node_id, node_name, kind, status, request, requested_by, created_at, started_at) VALUES (?,?,?,?,?,?,?,?,?,?)',
        id, n.tenant_id, n.id, n.name, 'auto', 'running', JSON.stringify(body.request || {}), 'schedule', now, now);
    }
    const j = db.get('SELECT * FROM patch_jobs WHERE id = ? AND node_id = ?', id, n.id);
    if (!j) throw new HttpError(404, 'unknown job');
    const status = ['running', 'success', 'partial', 'failed'].includes(body.status) ? body.status : 'failed';
    if (status === 'running') db.run("UPDATE patch_jobs SET status = 'running', started_at = COALESCE(started_at, ?) WHERE id = ?", now, id);
    else {
      const r = body.result || {};
      const result = { installed: (r.installed || []).slice(0, 500).map((x) => str(x, 300)), failed: (r.failed || []).slice(0, 500).map((x) => ({ title: str(x.title, 300), error: str(x.error, 300) })),
        rebootRequired: !!r.rebootRequired, rebooting: !!r.rebooting };
      db.run('UPDATE patch_jobs SET status = ?, result = ?, message = ?, finished_at = ?, started_at = COALESCE(started_at, ?) WHERE id = ?',
        status, JSON.stringify(result), str(body.message, 500), now, now, id);
      if (result.installed.length) db.run('UPDATE patch_state SET last_install_at = ? WHERE node_id = ?', now, n.id);
      if (result.rebootRequired && !result.rebooting) db.run('UPDATE patch_state SET reboot_pending = 1 WHERE node_id = ?', n.id);
    }
    return { jobId: id };
  });

  return { policyOf, deviceRow, nodesOf, CATEGORIES, profileTick, profileFor, openWindow };
}

module.exports = { install, categoryOf, CATEGORIES };
