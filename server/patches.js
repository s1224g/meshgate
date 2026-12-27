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

  // ---------- the agent ----------
  const agentConfig = (n) => ({ policy: policyOf(n.tenant_id), scanEveryHours: SCAN_EVERY_HOURS });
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

  return { policyOf, deviceRow, nodesOf, CATEGORIES };
}

module.exports = { install, categoryOf, CATEGORIES };
