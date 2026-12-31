'use strict';
/*
 * File-level backup, built on restic (https://restic.net).
 *
 * - Every machine has its own restic repository. Meshgate serves restic's REST
 *   protocol at /api/backup/r/<repo>/ and stores the (already encrypted) data
 *   in S3-compatible object storage, or on this server's disk.
 * - Agents get APPEND-ONLY access: they can add backups but never delete or
 *   overwrite them, so ransomware on a machine cannot destroy its own history.
 *   Retention (forget + prune) runs here, on the server, with full access.
 * - The provider holds the keys: each repository password is stored encrypted
 *   with the server key, so admins can browse, download and restore any time,
 *   even when the machine itself is gone.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { s3Storage, fsStorage } = require('./lib/storage');
const { loadKey, box } = require('./lib/secrets');

const TYPES = new Set(['data', 'keys', 'locks', 'snapshots', 'index']);
const MAX_OBJECT = 256 * 1024 * 1024;
const AGENT_SEEN_MS = 70_000;
const POLL_WAIT_MS = 25_000;
const RETENTION_EVERY_MS = 20 * 3600_000;
const DEFAULT_RETENTION = { daily: 14, weekly: 8, monthly: 12 };

function install(deps) {
  const { features, route, db, cfg, requireRole, requireUser, providerId, providerRole, HttpError, bad, audit, nodeAuth, bus, U, server } = deps;
  const secrets = box(loadKey(cfg.dbPath));
  const internalSecret = crypto.randomBytes(24).toString('hex'); // server-side restic: full access
  const agentSeen = new Map();
  const jobs = new Map();       // nodeId -> [job]
  const retentionQueue = [];
  let retentionBusy = false;

  // ---------- storage ----------
  const setting = (k) => db.get('SELECT value FROM platform_settings WHERE key = ?', k)?.value || null;
  function storageConfig() {
    const raw = setting('backup_storage');
    if (raw) { const c = JSON.parse(raw); return { ...c, secretAccessKey: secrets.open(c.secretAccessKey) }; }
    return null;
  }
  const localDir = cfg.backupDir || (cfg.dbPath === ':memory:' ? null : path.join(path.dirname(path.resolve(cfg.dbPath)), 'backups'));
  function storage() {
    const c = storageConfig();
    if (c) return s3Storage(c);
    if (!localDir) throw new HttpError(503, 'backup storage is not configured');
    return fsStorage(localDir);
  }

  // ---------- restic on the server (browse, download, retention) ----------
  const resticBin = cfg.resticBin || process.env.MESHGATE_RESTIC || 'restic';
  let resticOk = null;
  function resticAvailable() {
    if (resticOk !== null) return resticOk;
    try { require('node:child_process').execFileSync(resticCmd()[0], [...resticCmd().slice(1), 'version'], { stdio: 'ignore', timeout: 10_000 }); resticOk = true; }
    catch { resticOk = false; }
    return resticOk;
  }
  const resticCmd = () => (resticBin.endsWith('.js') ? [process.execPath, resticBin] : [resticBin]);
  function restic(repo, args) {
    const [bin, ...pre] = resticCmd();
    const port = server.address()?.port;
    return spawn(bin, [...pre, ...args], {
      env: {
        ...process.env,
        RESTIC_REPOSITORY: `rest:http://internal:${internalSecret}@127.0.0.1:${port}/api/backup/r/${repo.id}/`,
        RESTIC_PASSWORD: secrets.open(repo.password_enc),
        RESTIC_CACHE_DIR: path.join(localDir || require('node:os').tmpdir(), '.restic-cache'),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  }
  function resticJson(repo, args) {
    if (!resticAvailable()) return Promise.reject(new HttpError(503, 'restic is not installed on this server (the installer adds it; or set MESHGATE_RESTIC)'));
    return new Promise((resolve, reject) => {
      const p = restic(repo, args);
      let out = '', err = '';
      p.stdout.on('data', (d) => { out += d; });
      p.stderr.on('data', (d) => { err += d; });
      p.on('error', reject);
      p.on('close', (code) => (code === 0 ? resolve(out) : reject(new HttpError(502, `restic: ${err.trim().split('\n').pop() || `exit ${code}`}`))));
    });
  }

  // ---------- repositories ----------
  function repoFor(node) {
    let r = db.get('SELECT * FROM backup_repos WHERE id = ?', node.id);
    if (!r) {
      db.run(`INSERT INTO backup_repos (id, tenant_id, node_name, password_enc, agent_secret_enc, created_at) VALUES (?,?,?,?,?,?)`,
        node.id, node.tenant_id, node.name, secrets.seal(crypto.randomBytes(32).toString('base64url')), secrets.seal(crypto.randomBytes(24).toString('hex')), U.now());
      r = db.get('SELECT * FROM backup_repos WHERE id = ?', node.id);
    }
    return r;
  }
  const repoCreds = (r) => ({ repoId: r.id, secret: secrets.open(r.agent_secret_enc), password: secrets.open(r.password_enc) });

  // ---------- restic REST backend (/api/backup/r/<repo>/...) ----------
  function deny(res, status, msg) { res.writeHead(status, { 'content-type': 'text/plain' }); res.end(msg); }
  async function rest(req, res, url) {
    const m = /^\/api\/backup\/r\/([\w-]+)(\/.*)?$/.exec(url.pathname);
    if (!m) return deny(res, 404, 'not found');
    const repo = db.get('SELECT * FROM backup_repos WHERE id = ?', m[1]);
    const auth = /^Basic (.+)$/.exec(req.headers.authorization || '');
    const [user, pass] = auth ? Buffer.from(auth[1], 'base64').toString().split(/:(.*)/s) : [];
    const same = (a, b) => typeof a === 'string' && a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
    let full = false;
    if (repo && user === 'internal' && same(pass, internalSecret)) full = true;
    else if (!repo || user !== repo.id || !same(pass, secrets.open(repo.agent_secret_enc))) {
      res.setHeader('www-authenticate', 'Basic realm="meshgate-backup"');
      return deny(res, 401, 'unauthorized');
    }
    const sub = m[2] || '/';
    const base = `${repo.tenant_id}/${repo.id}`;
    const st = storage();
    try {
      if (sub === '/' && req.method === 'POST' && url.searchParams.get('create') === 'true') { res.writeHead(200); return res.end(); }
      if (sub === '/' && req.method === 'DELETE') return deny(res, 403, 'deleting a repository is not allowed');
      let type, name;
      if (sub === '/config') { type = 'config'; name = 'config'; }
      else {
        const p = /^\/([a-z]+)\/([a-f0-9]{64})?$/.exec(sub);
        if (!p || !TYPES.has(p[1])) return deny(res, 404, 'not found');
        [, type, name] = p;
      }
      if (!name) { // list
        if (req.method !== 'GET') return deny(res, 405, 'method not allowed');
        const items = await st.list(`${base}/${type}/`);
        if (String(req.headers.accept || '').includes('application/vnd.x.restic.rest.v2')) {
          res.writeHead(200, { 'content-type': 'application/vnd.x.restic.rest.v2' });
          return res.end(JSON.stringify(items.map((i) => ({ name: i.name, size: i.size }))));
        }
        res.writeHead(200, { 'content-type': 'application/vnd.x.restic.rest.v1' });
        return res.end(JSON.stringify(items.map((i) => i.name)));
      }
      const key = type === 'config' ? `${base}/config` : `${base}/${type}/${name}`;
      if (req.method === 'HEAD') {
        const size = await st.head(key);
        if (size === null) return deny(res, 404, 'not found');
        res.writeHead(200, { 'content-length': size }); return res.end();
      }
      if (req.method === 'GET') {
        const rm = /^bytes=(\d+)-(\d*)$/.exec(req.headers.range || '');
        const range = rm ? { start: +rm[1], end: rm[2] ? +rm[2] : undefined } : {};
        const obj = await st.get(key, range);
        if (!obj) return deny(res, 404, 'not found');
        if (rm) {
          const end = range.end ?? obj.size - 1;
          res.writeHead(206, { 'content-type': 'application/octet-stream', 'content-length': end - range.start + 1, 'content-range': `bytes ${range.start}-${end}/${obj.size}` });
        } else res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': obj.size });
        obj.stream.pipe(res);
        return undefined;
      }
      if (req.method === 'POST') {
        const size = +req.headers['content-length'];
        if (!Number.isFinite(size) || size < 0 || size > MAX_OBJECT) return deny(res, 411, 'content-length required (max 256 MB)');
        // Append-only for agents: existing objects are never replaced (locks excepted).
        if (!full && type !== 'locks' && (await st.head(key)) !== null) { req.resume(); return deny(res, 403, 'append-only: object exists'); }
        await st.put(key, req, size);
        res.writeHead(200); return res.end();
      }
      if (req.method === 'DELETE') {
        if (!full && type !== 'locks') return deny(res, 403, 'append-only: delete not allowed');
        await st.del(key);
        res.writeHead(200); return res.end();
      }
      return deny(res, 405, 'method not allowed');
    } catch (e) {
      console.error('backup storage:', e.message);
      if (!res.headersSent) deny(res, 500, 'storage error');
      else res.destroy();
    }
  }

  // ---------- plans ----------
  function readPlan(tid, body, cur) {
    const name = String(body.name ?? cur?.name ?? '').trim().slice(0, 80);
    if (!name) throw bad('give the plan a name');
    const list = (v, fallback) => (v === undefined ? fallback : (Array.isArray(v) ? v : String(v).split('\n')).map((s) => String(s).trim()).filter(Boolean).slice(0, 50));
    const paths = list(body.paths, cur ? JSON.parse(cur.paths) : []);
    if (!paths.length) throw bad('add at least one folder to back up');
    for (const p of paths) if (p.length > 400 || /[\0\r\n]/.test(p)) throw bad(`invalid path "${p.slice(0, 60)}"`);
    const excludes = list(body.excludes, cur ? JSON.parse(cur.excludes) : []);
    const sch = body.schedule ?? (cur ? JSON.parse(cur.schedule) : { type: 'daily', at: '02:00' });
    let schedule;
    if (sch.type === 'hours') {
      const every = Math.round(+sch.every);
      if (!(every >= 1 && every <= 24)) throw bad('run every 1 to 24 hours');
      schedule = { type: 'hours', every };
    } else {
      if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(String(sch.at))) throw bad('daily time must look like 02:00');
      schedule = { type: 'daily', at: sch.at };
    }
    const rt = body.retention ?? (cur ? JSON.parse(cur.retention) : DEFAULT_RETENTION);
    const n = (v, max) => Math.min(Math.max(Math.round(+v) || 0, 0), max);
    const retention = { daily: n(rt.daily, 366), weekly: n(rt.weekly, 260), monthly: n(rt.monthly, 120) };
    if (!retention.daily && !retention.weekly && !retention.monthly) throw bad('keep at least one backup (daily, weekly or monthly)');
    const ids = body.nodeIds ?? (cur ? JSON.parse(cur.node_ids) : []);
    if (!Array.isArray(ids)) throw bad('nodeIds must be a list');
    const nodeIds = [...new Set(ids.map(String))];
    for (const id of nodeIds) if (!db.get('SELECT 1 FROM nodes WHERE id = ? AND tenant_id = ?', id, tid)) throw bad('unknown machine in this plan');
    const enabled = body.enabled === undefined ? (cur ? !!cur.enabled : true) : !!body.enabled;
    return { name, paths, excludes, schedule, retention, nodeIds, enabled };
  }
  const publicPlan = (p) => ({ id: p.id, name: p.name, paths: JSON.parse(p.paths), excludes: JSON.parse(p.excludes), schedule: JSON.parse(p.schedule), retention: JSON.parse(p.retention), nodeIds: JSON.parse(p.node_ids), enabled: !!p.enabled });
  const plansFor = (node) => db.all('SELECT * FROM backup_plans WHERE tenant_id = ? AND enabled = 1', node.tenant_id).filter((p) => JSON.parse(p.node_ids).includes(node.id));

  // One computer's backup state, as the Backup console shows it.
  function nextBackup(n, plans) {
    let soonest = null; const daily = [];
    for (const pl of plans) {
      const s = pl.schedule || {};
      if (s.type === 'daily') { daily.push(s.at || '02:00'); continue; }
      const last = db.get("SELECT status, finished_at FROM backup_runs WHERE node_id = ? AND plan_id = ? AND kind = 'backup' AND finished_at IS NOT NULL ORDER BY finished_at DESC LIMIT 1", n.id, pl.id);
      const at = !last ? U.now() : last.status === 'failed' ? last.finished_at + 3600_000 : last.finished_at + (s.every || 24) * 3600_000;
      if (soonest === null || at < soonest) soonest = at;
    }
    return { at: soonest, daily: [...new Set(daily)].sort() };
  }
  function machineRow(n, tid, plans, repoBytes) {
    const last = db.get("SELECT * FROM backup_runs WHERE repo_id = ? AND kind = 'backup' AND status != 'queued' ORDER BY created_at DESC LIMIT 1", n.id);
    const ok = db.get("SELECT finished_at FROM backup_runs WHERE repo_id = ? AND kind = 'backup' AND status IN ('success','warning') ORDER BY finished_at DESC LIMIT 1", n.id);
    const mine = plans.filter((pl) => pl.nodeIds.includes(n.id) && pl.enabled);
    const backupOn = !!features(n.id, tid).backup;
    const detail = last ? JSON.parse(last.detail) : {};
    const lastRun = last && { status: last.status, at: last.finished_at || last.started_at, message: last.message, plan: last.plan_name, ...detail };
    // Which tab it falls under.
    const state = !backupOn ? 'blocked' : last?.status === 'running' ? 'running' : detail.canceled ? 'canceled'
      : last?.status === 'failed' ? 'failure' : !mine.length || !ok ? 'notProtected' : 'ok';
    return {
      id: n.id, name: n.name, os: n.os, online: !!n.last_seen && U.now() - n.last_seen < AGENT_SEEN_MS,
      available: !!agentSeen.get(n.id) && U.now() - agentSeen.get(n.id) < AGENT_SEEN_MS && backupOn,
      backupOn, plans: plans.filter((pl) => pl.nodeIds.includes(n.id)).map((pl) => pl.id),
      hasBackups: !!db.get('SELECT 1 FROM backup_repos WHERE id = ?', n.id) && !!ok,
      last: lastRun, lastSuccessAt: ok?.finished_at || null, state,
      storageBytes: repoBytes?.get(n.id) ?? null, agentVersion: n.agent_version || null, next: mine.length && backupOn ? nextBackup(n, mine) : null,
      check: checkOf(n.id),
    };
  }
  // Storage per computer: from the (slow) storage listing, refreshed in the background, never awaited by a page.
  let usageRunning = false;
  const cachedRepoBytes = () => {
    if (U.now() - usageCache.at >= 6 * 3600_000 && !usageRunning) { usageRunning = true; usage().catch(() => {}).finally(() => { usageRunning = false; }); }
    return usageCache.repos || null;
  };
  const tenantPlans = (tid) => db.all('SELECT * FROM backup_plans WHERE tenant_id = ? ORDER BY name', tid).map(publicPlan);
  const orphansOf = (tid, repoBytes) => db.all('SELECT id, node_name FROM backup_repos WHERE tenant_id = ? AND id NOT IN (SELECT id FROM nodes)', tid)
    .map((r) => ({ id: r.id, name: r.node_name, removed: true, plans: [], hasBackups: true, available: false, online: false, state: 'blocked', storageBytes: repoBytes?.get(r.id) ?? null }));
  const machinesOf = (tid, plans, repoBytes) => [
    ...db.all('SELECT id, name, os, last_seen, managed, agent_version FROM nodes WHERE tenant_id = ? AND managed = 1 AND id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL) ORDER BY name', tid).map((n) => machineRow(n, tid, plans, repoBytes)),
    ...orphansOf(tid, repoBytes),
  ];
  const storageInfo = () => { const c = storageConfig(); const hl = health(); const hh = hl && { ok: hl.ok, at: hl.at, error: hl.error }; return c ? { kind: 's3', endpoint: c.endpoint, bucket: c.bucket, health: hh } : localDir ? { kind: 'disk', health: hh } : null; };
  const latestAgent = () => { try { return /const VERSION = '([^']+)'/.exec(fs.readFileSync(path.join(__dirname, '..', 'agent', 'meshgate-agent.js'), 'utf8'))[1]; } catch { return null; } };

  route('GET', '/api/t/:tid/backup', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    const plans = tenantPlans(p.tid);
    const repoBytes = cachedRepoBytes();
    const runs = db.all('SELECT * FROM backup_runs WHERE tenant_id = ? ORDER BY created_at DESC LIMIT 50', p.tid).map(publicRun);
    return { storage: storageInfo(), resticOnServer: resticAvailable(), plans, machines: machinesOf(p.tid, plans, repoBytes), runs, latestAgent: latestAgent() };
  });

  // Every customer's computers in one list (provider admins).
  route('GET', '/api/provider/backup', ({ req }) => {
    const u = requireUser(req);
    if (!u.is_superadmin && !providerRole(u)) throw new HttpError(403, 'provider admins only');
    const prov = providerId();
    const repoBytes = cachedRepoBytes();
    const groups = db.all('SELECT id, name FROM tenants ORDER BY name').map((t) => {
      const plans = tenantPlans(t.id);
      return { id: t.id, name: t.name, provider: t.id === prov, plans: plans.length, machines: machinesOf(t.id, plans, repoBytes) };
    });
    return { storage: storageInfo(), resticOnServer: resticAvailable(), groups, latestAgent: latestAgent() };
  });

  const publicRun = (r) => ({ id: r.id, machine: r.node_name, nodeId: r.node_id, planId: r.plan_id, plan: r.plan_name, kind: r.kind, status: r.status, requestedBy: r.requested_by, message: r.message, createdAt: r.created_at, startedAt: r.started_at, finishedAt: r.finished_at, ...JSON.parse(r.detail) });

  route('POST', '/api/t/:tid/backup/plans', ({ req, p, body }) => {
    requireRole(req, p.tid, 'admin');
    const v = readPlan(p.tid, body);
    const id = U.id('bpl');
    db.run('INSERT INTO backup_plans (id, tenant_id, name, paths, excludes, schedule, retention, node_ids, enabled, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)',
      id, p.tid, v.name, JSON.stringify(v.paths), JSON.stringify(v.excludes), JSON.stringify(v.schedule), JSON.stringify(v.retention), JSON.stringify(v.nodeIds), v.enabled ? 1 : 0, U.now());
    audit(p.tid, req.user.email, 'backup.plan.create', v.name, { paths: v.paths, machines: v.nodeIds.length });
    for (const nid of v.nodeIds) bus.emit(`backup:${nid}`);
    return publicPlan(db.get('SELECT * FROM backup_plans WHERE id = ?', id));
  });

  route('PATCH', '/api/t/:tid/backup/plans/:pid', ({ req, p, body }) => {
    requireRole(req, p.tid, 'admin');
    const cur = db.get('SELECT * FROM backup_plans WHERE id = ? AND tenant_id = ?', p.pid, p.tid);
    if (!cur) throw new HttpError(404, 'plan not found');
    const v = readPlan(p.tid, body, cur);
    db.run('UPDATE backup_plans SET name = ?, paths = ?, excludes = ?, schedule = ?, retention = ?, node_ids = ?, enabled = ? WHERE id = ?',
      v.name, JSON.stringify(v.paths), JSON.stringify(v.excludes), JSON.stringify(v.schedule), JSON.stringify(v.retention), JSON.stringify(v.nodeIds), v.enabled ? 1 : 0, cur.id);
    audit(p.tid, req.user.email, 'backup.plan.update', v.name);
    for (const nid of new Set([...JSON.parse(cur.node_ids), ...v.nodeIds])) bus.emit(`backup:${nid}`);
    return publicPlan(db.get('SELECT * FROM backup_plans WHERE id = ?', cur.id));
  });

  route('DELETE', '/api/t/:tid/backup/plans/:pid', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    const cur = db.get('SELECT * FROM backup_plans WHERE id = ? AND tenant_id = ?', p.pid, p.tid);
    if (!cur) throw new HttpError(404, 'plan not found');
    db.run('DELETE FROM backup_plans WHERE id = ?', cur.id);
    db.run("UPDATE mon_alerts SET resolved_at = ?, resolved_by = 'plan removed' WHERE tenant_id = ? AND key LIKE ? AND resolved_at IS NULL", U.now(), p.tid, `backup%:${cur.id}`);
    audit(p.tid, req.user.email, 'backup.plan.delete', cur.name, 'existing backups are kept');
    for (const nid of JSON.parse(cur.node_ids)) bus.emit(`backup:${nid}`);
    return { ok: true };
  });

  function queueJob(node, job) {
    const list = jobs.get(node.id) || [];
    list.push(job);
    jobs.set(node.id, list);
    bus.emit(`backup:${node.id}`);
  }

  // Back up now: one plan (planId), or every plan the machine is in.
  function runNow(n, tid, user, planId) {
    const all = plansFor(n);
    const plans = planId ? all.filter((x) => x.id === planId) : all;
    if (!plans.length) throw bad(planId ? 'this machine is not in that plan' : `${n.name} has no backup plan yet: choose its folders first`);
    if (!features(n.id, tid).backup) throw new HttpError(409, `Backup is turned off for ${n.name}: switch on its Backup icon`);
    if (!agentSeen.get(n.id) || U.now() - agentSeen.get(n.id) > AGENT_SEEN_MS) throw new HttpError(409, `${n.name} is offline, or its agent does not support backup yet`);
    for (const plan of plans) queueJob(n, { kind: 'backup', planId: plan.id, requestedBy: user.email });
    audit(tid, user.email, 'backup.run', n.name, plans.map((x) => x.name).join(', '));
    return plans.map((x) => x.name);
  }
  route('POST', '/api/t/:tid/backup/machines/:nid/run', ({ req, p, body }) => {
    requireRole(req, p.tid, 'admin');
    const n = db.get('SELECT * FROM nodes WHERE id = ? AND tenant_id = ?', p.nid, p.tid);
    if (!n) throw new HttpError(404, 'machine not found');
    return { ok: true, plans: runNow(n, p.tid, req.user, body.planId ? String(body.planId) : null) };
  });
  // Stop: drop its waiting backups and end the one running now (reported as canceled).
  route('POST', '/api/t/:tid/backup/machines/:nid/cancel', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    const n = db.get('SELECT * FROM nodes WHERE id = ? AND tenant_id = ?', p.nid, p.tid);
    if (!n) throw new HttpError(404, 'machine not found');
    const left = (jobs.get(n.id) || []).filter((j) => j.kind !== 'backup');
    jobs.set(n.id, left);
    queueJob(n, { kind: 'cancel', requestedBy: req.user.email });
    audit(p.tid, req.user.email, 'backup.cancel', n.name, '');
    return { ok: true };
  });
  // Take a machine out of every plan; its backups are kept (restore stays possible).
  route('POST', '/api/t/:tid/backup/machines/:nid/remove', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    const n = db.get('SELECT * FROM nodes WHERE id = ? AND tenant_id = ?', p.nid, p.tid);
    if (!n) throw new HttpError(404, 'machine not found');
    const changed = [];
    for (const pl of db.all('SELECT * FROM backup_plans WHERE tenant_id = ?', p.tid)) {
      const ids = JSON.parse(pl.node_ids);
      if (!ids.includes(n.id)) continue;
      db.run('UPDATE backup_plans SET node_ids = ? WHERE id = ?', JSON.stringify(ids.filter((x) => x !== n.id)), pl.id);
      changed.push(pl.name);
    }
    db.run("UPDATE mon_alerts SET resolved_at = ?, resolved_by = 'removed from backup' WHERE node_id = ? AND key LIKE 'backup%' AND resolved_at IS NULL", U.now(), n.id);
    audit(p.tid, req.user.email, 'backup.remove', n.name, changed.length ? `removed from ${changed.join(', ')}; backups kept` : 'was in no plan');
    bus.emit(`backup:${n.id}`);
    return { ok: true, plans: changed };
  });

  // Back up every machine of the organization that has a plan, now.
  route('POST', '/api/t/:tid/backup/run', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    const started = [], skipped = [];
    for (const n of db.all('SELECT * FROM nodes WHERE tenant_id = ? AND managed = 1 AND disabled = 0 AND id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL) ORDER BY name', p.tid)) {
      if (!plansFor(n).length) continue;
      try { runNow(n, p.tid, req.user, null); started.push(n.name); } catch (e) { skipped.push({ name: n.name, reason: e.message }); }
    }
    if (!started.length && !skipped.length) throw bad('no machine has a backup plan yet');
    return { started, skipped };
  });

  // ---------- browse / download / restore (server-side restic) ----------
  function getRepo(tid, rid) {
    const r = db.get('SELECT * FROM backup_repos WHERE id = ? AND tenant_id = ?', rid, tid);
    if (!r) throw new HttpError(404, 'no backups for this machine');
    return r;
  }
  const validSnap = (s) => { if (!/^[a-f0-9]{8,64}$/.test(String(s))) throw bad('invalid snapshot id'); return s; };
  const validPath = (s) => { const v = String(s || '/'); if (!v.startsWith('/') || /[\0\r\n]/.test(v) || v.length > 1000) throw bad('invalid path'); return v; };

  // The folder picker: list a folder on the machine, through its agent.
  const browsing = new Map(); // reqId -> { nodeId, resolve }
  // One computer's backup and restore history (the device view's View Logs).
  route('GET', '/api/t/:tid/backup/machines/:nid/runs', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    return db.all('SELECT * FROM backup_runs WHERE tenant_id = ? AND (node_id = ? OR repo_id = ?) ORDER BY created_at DESC LIMIT 100', p.tid, p.nid, p.nid).map(publicRun);
  });

  route('GET', '/api/t/:tid/backup/machines/:nid/browse', async ({ req, p, url }) => {
    requireRole(req, p.tid, 'admin');
    const n = db.get('SELECT * FROM nodes WHERE id = ? AND tenant_id = ?', p.nid, p.tid);
    if (!n) throw new HttpError(404, 'machine not found');
    if (!agentSeen.get(n.id) || U.now() - agentSeen.get(n.id) > AGENT_SEEN_MS) throw new HttpError(409, `${n.name} is offline, or its agent does not support backup yet`);
    const reqId = U.id('brw');
    const result = new Promise((resolve) => {
      const timer = setTimeout(() => { browsing.delete(reqId); resolve(null); }, 20_000);
      browsing.set(reqId, { nodeId: n.id, resolve: (r) => { clearTimeout(timer); browsing.delete(reqId); resolve(r); } });
    });
    queueJob(n, { kind: 'browse', reqId, path: String(url.searchParams.get('path') || '').slice(0, 1024) });
    const r = await result;
    if (!r) throw new HttpError(504, `${n.name} did not answer (update its agent if this keeps happening)`);
    return r;
  });
  route('POST', '/api/agent/v1/backup/browse', ({ req, body }) => {
    const n = nodeAuth(req);
    const w = browsing.get(String(body.reqId));
    if (!w || w.nodeId !== n.id) throw new HttpError(404, 'unknown request');
    const r = body.result || {};
    w.resolve({
      path: String(r.path || ''), error: r.error ? String(r.error).slice(0, 200) : null, truncated: !!r.truncated,
      entries: (Array.isArray(r.entries) ? r.entries : []).slice(0, 2000).map((e) => ({ name: String(e.name).slice(0, 260), path: String(e.path).slice(0, 1024), dir: !!e.dir, size: Number.isFinite(+e.size) && e.size !== null ? +e.size : null })),
    });
    return { ok: true };
  });

  route('GET', '/api/t/:tid/backup/machines/:nid/snapshots', async ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    const r = getRepo(p.tid, p.nid);
    const list = JSON.parse((await resticJson(r, ['snapshots', '--json'])) || '[]');
    const plans = Object.fromEntries(db.all('SELECT id, name FROM backup_plans WHERE tenant_id = ?', p.tid).map((x) => [x.id, x.name]));
    return list.map((s) => ({
      id: s.id, shortId: s.short_id || s.id.slice(0, 8), time: s.time, paths: s.paths, host: s.hostname,
      plan: plans[(s.tags || []).find((t) => t.startsWith('plan:'))?.slice(5)] || null,
      files: s.summary?.total_files_processed ?? null, bytes: s.summary?.total_bytes_processed ?? null,
    })).sort((a, b) => (a.time < b.time ? 1 : -1));
  });

  route('GET', '/api/t/:tid/backup/machines/:nid/snapshots/:sid/ls', async ({ req, p, url }) => {
    requireRole(req, p.tid, 'admin');
    const r = getRepo(p.tid, p.nid);
    const dir = validPath(url.searchParams.get('path'));
    const out = await resticJson(r, ['ls', '--json', validSnap(p.sid), dir]);
    const items = [];
    for (const line of out.split('\n')) {
      if (!line.trim()) continue;
      let o; try { o = JSON.parse(line); } catch { continue; }
      if (o.struct_type !== 'node' || o.path === dir) continue;
      if (path.posix.dirname(o.path) !== (dir === '/' ? '/' : dir.replace(/\/$/, ''))) continue;
      items.push({ name: o.name, path: o.path, type: o.type, size: o.size ?? null, mtime: o.mtime });
    }
    items.sort((a, b) => (a.type === b.type ? a.name.localeCompare(b.name) : a.type === 'dir' ? -1 : 1));
    return { path: dir, items };
  });

  route('GET', '/api/t/:tid/backup/machines/:nid/snapshots/:sid/download', async ({ req, res, p, url }) => {
    requireRole(req, p.tid, 'admin');
    const r = getRepo(p.tid, p.nid);
    const file = validPath(url.searchParams.get('path'));
    const dir = url.searchParams.get('dir') === '1';
    if (!resticAvailable()) throw new HttpError(503, 'restic is not installed on this server');
    const base = path.posix.basename(file) || 'backup';
    const proc = restic(r, ['dump', ...(dir ? ['--archive', 'zip'] : []), validSnap(p.sid), file]);
    audit(p.tid, req.user.email, 'backup.download', r.node_name, file);
    await new Promise((resolve) => {
      let started = false, err = '';
      proc.stderr.on('data', (d) => { err += d; });
      proc.stdout.once('data', () => {
        started = true;
        res.writeHead(200, {
          'content-type': dir ? 'application/zip' : 'application/octet-stream',
          'content-disposition': `attachment; filename="${(dir ? `${base}.zip` : base).replace(/[^\w.\- ]/g, '_')}"`,
          'cache-control': 'no-store',
        });
      });
      proc.stdout.pipe(res);
      proc.on('close', (code) => {
        if (!started) {
          if (code === 0) { res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-disposition': `attachment; filename="${base}"` }); res.end(); }
          else { res.writeHead(502, { 'content-type': 'application/json' }); res.end(JSON.stringify({ error: `restic: ${err.trim().split('\n').pop()}` })); }
        }
        resolve();
      });
      res.on('close', () => proc.kill());
    });
    return undefined;
  });

  route('POST', '/api/t/:tid/backup/machines/:nid/restore', ({ req, p, body }) => {
    requireRole(req, p.tid, 'admin');
    const r = getRepo(p.tid, p.nid);
    const snapshot = validSnap(body.snapshotId);
    const item = validPath(body.path);
    const targetNode = db.get('SELECT * FROM nodes WHERE id = ? AND tenant_id = ?', String(body.targetNodeId || p.nid), p.tid);
    if (!targetNode) throw bad('choose a machine in this organization to restore to');
    if (!agentSeen.get(targetNode.id) || U.now() - agentSeen.get(targetNode.id) > AGENT_SEEN_MS) throw new HttpError(409, `${targetNode.name} is offline, or its agent does not support restores yet`);
    const targetDir = body.targetDir ? String(body.targetDir).trim().slice(0, 400) : null;
    if (targetDir !== null && (!targetDir || /[\0\r\n]/.test(targetDir))) throw bad('invalid target folder');
    if (targetDir === null && targetNode.id !== r.id) throw bad('restoring to the original location only works on the same machine; choose a folder');
    const id = U.id('brn');
    const detail = { snapshot, item, isDir: !!body.isDir, target: targetDir || 'original location', targetMachine: targetNode.name };
    db.run(`INSERT INTO backup_runs (id, tenant_id, repo_id, node_id, node_name, kind, status, requested_by, detail, created_at)
      VALUES (?,?,?,?,?,'restore','queued',?,?,?)`, id, p.tid, r.id, targetNode.id, targetNode.name, req.user.email, JSON.stringify(detail), U.now());
    queueJob(targetNode, { kind: 'restore', runId: id, source: repoCreds(r), snapshot, item, isDir: !!body.isDir, targetDir });
    audit(p.tid, req.user.email, 'backup.restore', r.node_name, detail);
    return { ok: true, runId: id };
  });

  // ---------- agent API ----------
  function agentConfig(n) {
    if (!features(n.id, n.tenant_id).backup) return { plans: [] }; // Backup turned off: nothing runs
    const plans = plansFor(n);
    if (!plans.length) return { plans: [] };
    const r = repoFor(n);
    const resticExe = path.join(__dirname, '..', 'agent', 'vendor', 'restic.exe');
    return {
      repo: repoCreds(r),
      resticSha256: fs.existsSync(resticExe) ? crypto.createHash('sha256').update(fs.readFileSync(resticExe)).digest('hex') : null,
      plans: plans.map((pl) => ({ id: pl.id, name: pl.name, paths: JSON.parse(pl.paths), excludes: JSON.parse(pl.excludes), schedule: JSON.parse(pl.schedule) })),
    };
  }

  route('POST', '/api/agent/v1/backup/poll', async ({ req, res, body }) => {
    const n = nodeAuth(req);
    agentSeen.set(n.id, U.now());
    const take = () => { const l = jobs.get(n.id) || []; jobs.delete(n.id); return l; };
    const configHash = (c) => crypto.createHash('sha256').update(JSON.stringify(c)).digest('hex').slice(0, 16);
    let config = agentConfig(n);
    if ((jobs.get(n.id) || []).length || body.hash !== configHash(config)) return { hash: configHash(config), config, jobs: take() };
    await new Promise((resolve) => {
      const ev = `backup:${n.id}`;
      const done = () => { clearTimeout(timer); bus.off(ev, done); res.off('close', done); resolve(); };
      const timer = setTimeout(done, POLL_WAIT_MS);
      bus.on(ev, done);
      res.on('close', done);
    });
    if (res.destroyed) return undefined;
    agentSeen.set(n.id, U.now());
    config = agentConfig(n);
    return { hash: configHash(config), config, jobs: take() };
  });

  route('POST', '/api/agent/v1/backup/start', ({ req, body }) => {
    const n = nodeAuth(req);
    if (body.runId) { // a queued restore
      const run = db.get("SELECT id FROM backup_runs WHERE id = ? AND node_id = ? AND status = 'queued'", String(body.runId), n.id);
      if (!run) throw new HttpError(404, 'unknown run');
      db.run("UPDATE backup_runs SET status = 'running', started_at = ? WHERE id = ?", U.now(), run.id);
      return { runId: run.id };
    }
    const plan = db.get('SELECT * FROM backup_plans WHERE id = ? AND tenant_id = ?', String(body.planId), n.tenant_id);
    if (!plan) throw new HttpError(404, 'unknown plan');
    const r = repoFor(n);
    const id = U.id('brn');
    db.run(`INSERT INTO backup_runs (id, tenant_id, repo_id, node_id, node_name, plan_id, plan_name, kind, status, requested_by, created_at, started_at)
      VALUES (?,?,?,?,?,?,?,'backup','running',?,?,?)`, id, n.tenant_id, r.id, n.id, n.name, plan.id, plan.name, body.requestedBy ? String(body.requestedBy).slice(0, 120) : 'schedule', U.now(), U.now());
    return { runId: id };
  });

  route('POST', '/api/agent/v1/backup/finish', ({ req, body }) => {
    const n = nodeAuth(req);
    const run = db.get('SELECT * FROM backup_runs WHERE id = ? AND node_id = ?', String(body.runId), n.id);
    if (!run) throw new HttpError(404, 'unknown run');
    const canceled = body.status === 'canceled'; // stored as failed + canceled (the table predates it)
    const status = ['success', 'warning', 'failed'].includes(body.status) ? body.status : 'failed';
    const s = body.summary || {};
    const num = (v) => (Number.isFinite(+v) && +v >= 0 ? Math.round(+v) : null);
    const detail = { ...JSON.parse(run.detail), ...(canceled ? { canceled: true } : {}), ...(run.kind === 'backup' ? {
      snapshot: /^[a-f0-9]{8,64}$/.test(String(s.snapshotId || '')) ? s.snapshotId : null,
      filesNew: num(s.filesNew), filesChanged: num(s.filesChanged), bytesAdded: num(s.bytesAdded), filesTotal: num(s.filesTotal), bytesTotal: num(s.bytesTotal),
    } : { filesRestored: num(s.filesRestored) }) };
    db.run('UPDATE backup_runs SET status = ?, message = ?, detail = ?, finished_at = ? WHERE id = ?',
      status, String(body.message || '').slice(0, 500), JSON.stringify(detail), U.now(), run.id);
    if (run.kind === 'backup') {
      const key = `backup:${run.plan_id}`;
      if (canceled) { /* stopped on purpose: no alert */ } else if (status === 'failed') openAlert(n, key, 'critical', `Backup "${run.plan_name}" failed: ${String(body.message || 'unknown error').slice(0, 160)}`);
      else {
        resolveAlert(n.id, key);
        resolveAlert(n.id, `backup-stale:${run.plan_id}`);
        const repo = db.get('SELECT * FROM backup_repos WHERE id = ?', run.repo_id);
        if (!repo.last_retention_at || U.now() - repo.last_retention_at > RETENTION_EVERY_MS) enqueueRetention(repo.id);
      }
    }
    return { ok: true };
  });

  // ---------- alerts (shown in Monitoring and on the Customers dashboard) ----------
  function openAlert(n, key, severity, message) {
    if (db.get('SELECT 1 FROM node_unmanaged WHERE node_id = ?', n.id)) return null; // not managed: no alerts
    const cur = db.get('SELECT id FROM mon_alerts WHERE node_id = ? AND key = ? AND resolved_at IS NULL', n.id, key);
    if (cur) return db.run('UPDATE mon_alerts SET severity = ?, message = ?, updated_at = ? WHERE id = ?', severity, message, U.now(), cur.id);
    return db.run(`INSERT INTO mon_alerts (id, tenant_id, node_id, node_name, rule, key, severity, message, opened_at, updated_at)
      VALUES (?,?,?,?,'backup',?,?,?,?,?)`, U.id('alr'), n.tenant_id, n.id, n.name, key, severity, message, U.now(), U.now());
  }
  const resolveAlert = (nodeId, key) => db.run("UPDATE mon_alerts SET resolved_at = ?, resolved_by = 'auto' WHERE node_id = ? AND key = ? AND resolved_at IS NULL", U.now(), nodeId, key);

  // ---------- storage health and backup integrity ----------
  // Every hour: write, read back and delete a small file in the backup storage. A failure is a critical alert
  // (for the provider) until a check passes again.
  const checkOf = (repoId) => { const r = db.get('SELECT * FROM backup_checks WHERE repo_id = ?', repoId); return r ? { ok: !!r.ok, at: r.checked_at, message: r.message } : null; };
  const health = () => { try { return JSON.parse(setting('backup_storage_health') || 'null'); } catch { return null; } };
  const putSetting = (k, v) => db.run('INSERT INTO platform_settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value', k, v);
  function platformAlert(key, open, message) {
    const tid = providerId() || db.get('SELECT id FROM tenants ORDER BY created_at LIMIT 1')?.id;
    if (!tid) return;
    const cur = db.get('SELECT id FROM mon_alerts WHERE node_id IS NULL AND key = ? AND resolved_at IS NULL', key);
    if (open && cur) db.run('UPDATE mon_alerts SET message = ?, updated_at = ? WHERE id = ?', message, U.now(), cur.id);
    else if (open) db.run(`INSERT INTO mon_alerts (id, tenant_id, node_id, node_name, rule, key, severity, message, opened_at, updated_at)
      VALUES (?,?,NULL,'Backup storage','backup',?,'critical',?,?,?)`, U.id('alr'), tid, key, message, U.now(), U.now());
    else if (cur) db.run("UPDATE mon_alerts SET resolved_at = ?, resolved_by = 'auto' WHERE id = ?", U.now(), cur.id);
  }
  let storageChecking = null;
  function checkStorage() {
    if (storageChecking) return storageChecking;
    storageChecking = (async () => {
      const c = storageConfig();
      if (!c && !localDir) return null;
      const t0 = Date.now(), key = `_meshgate-health/${crypto.randomBytes(6).toString('hex')}`;
      let error = '', step = 'connecting';
      try {
        const st = storage();
        const payload = Buffer.from(`meshgate storage check ${t0}`);
        step = 'writing a test file';
        await st.put(key, require('node:stream').Readable.from([payload]), payload.length);
        step = 'reading it back';
        const got = await st.get(key);
        const chunks = []; for await (const ch of got.stream) chunks.push(ch);
        if (!Buffer.concat(chunks).equals(payload)) throw new Error('read back different data');
        step = 'deleting it';
        await st.del(key);
      } catch (e) { error = `${String(e.message || e).slice(0, 300)} (while ${step})`; }
      const h = { ok: !error, at: U.now(), ms: Date.now() - t0, error, kind: c ? 's3' : 'disk', target: c ? `${c.endpoint}/${c.bucket}` : 'server disk' };
      if (h.ok) h.lastOkAt = h.at; else h.lastOkAt = health()?.lastOkAt || null;
      putSetting('backup_storage_health', JSON.stringify(h));
      platformAlert('backup-storage', !h.ok, `Backup storage is not working (${h.target}): ${error}. Backups and restores will fail until it is fixed.`);
      return h;
    })().finally(() => { storageChecking = null; });
    return storageChecking;
  }
  // Every week (one computer at a time): restic check of each computer's backups, which reads the
  // repository's structure and indexes. A damaged repository is a critical alert for that computer.
  const CHECK_EVERY = 7 * 86400_000;
  let repoChecking = false;
  async function checkRepo(repo) {
    let ok = true, message = '';
    try { await resticJson(repo, ['check']); message = 'No errors found'; }
    catch (e) {
      message = String(e.message || e).replace(/^restic: /, '').slice(0, 300);
      if (/locked|lock/i.test(message)) return { ok: null, message: 'Busy (a backup or cleanup was running); checks again later' };
      ok = false;
    }
    db.run(`INSERT INTO backup_checks (repo_id, checked_at, ok, message) VALUES (?,?,?,?)
      ON CONFLICT (repo_id) DO UPDATE SET checked_at = excluded.checked_at, ok = excluded.ok, message = excluded.message`, repo.id, U.now(), ok ? 1 : 0, message);
    const n = db.get('SELECT id, tenant_id, name FROM nodes WHERE id = ?', repo.id);
    if (n) { if (ok) resolveAlert(n.id, 'backup-check'); else openAlert(n, 'backup-check', 'critical', `Backup check found a problem with ${n.name}'s backups: ${message}`); }
    return { ok, message };
  }
  async function checkRepos() {
    if (repoChecking || retentionBusy || !resticAvailable()) return;
    repoChecking = true;
    try {
      const due = db.all(`SELECT r.* FROM backup_repos r LEFT JOIN backup_checks c ON c.repo_id = r.id
        WHERE (c.checked_at IS NULL OR c.checked_at < ?) AND EXISTS (SELECT 1 FROM backup_runs b WHERE b.repo_id = r.id AND b.status IN ('success','warning'))
        ORDER BY c.checked_at IS NOT NULL, c.checked_at LIMIT 3`, U.now() - CHECK_EVERY);
      for (const repo of due) {
        if (db.get("SELECT 1 FROM backup_runs WHERE repo_id = ? AND status IN ('queued','running')", repo.id)) continue; // a backup is running: next time
        await checkRepo(repo);
      }
    } finally { repoChecking = false; }
  }
  route('POST', '/api/platform/backup-storage/check', async ({ req }) => {
    if (!req.user?.sysadmin) throw new HttpError(403, 'only a System Administrator can do this');
    const h = await checkStorage();
    if (!h) throw bad('backup storage is not set up');
    return h;
  });
  route('POST', '/api/t/:tid/backup/machines/:nid/check', async ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    const repo = db.get('SELECT * FROM backup_repos WHERE id = ? AND tenant_id = ?', p.nid, p.tid);
    if (!repo) throw new HttpError(404, 'no backups for this computer');
    if (!resticAvailable()) throw new HttpError(503, 'restic is not installed on this server');
    const r = await checkRepo(repo);
    return { ...r, check: checkOf(repo.id) };
  });
  const healthTimer = setInterval(() => { checkStorage().catch(() => {}); checkRepos().catch(() => {}); }, 3600_000);
  healthTimer.unref?.();
  const firstCheck = setTimeout(() => { checkStorage().catch(() => {}); }, 120_000);
  firstCheck.unref?.();

  // A plan's machine with no successful backup for twice its interval (at least 26 h for daily plans).
  function staleCheck() {
    for (const plan of db.all('SELECT * FROM backup_plans WHERE enabled = 1')) {
      const sch = JSON.parse(plan.schedule);
      const limit = sch.type === 'hours' ? Math.max(2 * sch.every, 3) * 3600_000 : 26 * 3600_000;
      for (const nid of JSON.parse(plan.node_ids)) {
        const n = db.get('SELECT id, tenant_id, name, disabled FROM nodes WHERE id = ?', nid);
        if (!n || n.disabled) continue;
        const ok = db.get("SELECT MAX(finished_at) AS t FROM backup_runs WHERE repo_id = ? AND plan_id = ? AND status IN ('success','warning')", nid, plan.id).t;
        const since = ok || plan.created_at;
        if (U.now() - since > limit) openAlert(n, `backup-stale:${plan.id}`, 'warning', `No successful "${plan.name}" backup ${ok ? `since ${new Date(ok).toISOString().slice(0, 16).replace('T', ' ')} UTC` : 'yet'}`);
      }
    }
  }

  // ---------- retention (server-side forget + prune) ----------
  function enqueueRetention(repoId) { if (!retentionQueue.includes(repoId)) retentionQueue.push(repoId); runRetention(); }
  async function runRetention() {
    if (retentionBusy || !retentionQueue.length || !resticAvailable()) return;
    retentionBusy = true;
    const repo = db.get('SELECT * FROM backup_repos WHERE id = ?', retentionQueue.shift());
    try {
      if (repo) {
        const plans = db.all('SELECT * FROM backup_plans WHERE tenant_id = ?', repo.tenant_id).filter((p) => JSON.parse(p.node_ids).includes(repo.id));
        for (const p of plans) {
          const rt = JSON.parse(p.retention);
          await resticJson(repo, ['forget', '--tag', `plan:${p.id}`, '--group-by', 'host,tags', ...(rt.daily ? ['--keep-daily', String(rt.daily)] : []),
            ...(rt.weekly ? ['--keep-weekly', String(rt.weekly)] : []), ...(rt.monthly ? ['--keep-monthly', String(rt.monthly)] : [])]);
        }
        if (plans.length) await resticJson(repo, ['prune']);
        db.run('UPDATE backup_repos SET last_retention_at = ? WHERE id = ?', U.now(), repo.id);
      }
    } catch (e) { console.error(`backup retention for ${repo?.node_name}:`, e.message); }
    retentionBusy = false;
    setImmediate(runRetention);
  }

  // ---------- platform storage settings ----------
  route('GET', '/api/platform/backup-storage', ({ req }) => {
    if (!req.user?.sysadmin) throw new HttpError(403, 'only a System Administrator can see this');
    const c = storageConfig();
    return { configured: !!c, ...(c ? { endpoint: c.endpoint, region: c.region, bucket: c.bucket, prefix: c.prefix || '', accessKeyId: c.accessKeyId } : {}), resticOnServer: resticAvailable(), localFallback: !!localDir,
      health: health(), checks: db.get('SELECT COUNT(*) AS n, SUM(ok = 0) AS bad, MIN(checked_at) AS oldest FROM backup_checks') };
  });

  route('PUT', '/api/platform/backup-storage', async ({ req, body }) => {
    if (!req.user?.sysadmin) throw new HttpError(403, 'only a System Administrator can change this');
    if (body.clear) { db.run("DELETE FROM platform_settings WHERE key = 'backup_storage'"); audit(null, req.user.email, 'backup.storage', 'cleared'); return { ok: true }; }
    const cur = storageConfig();
    const c = {
      endpoint: String(body.endpoint || '').trim().replace(/\/+$/, ''), region: String(body.region || 'us-east-1').trim(),
      bucket: String(body.bucket || '').trim(), prefix: String(body.prefix || '').trim().replace(/^\/+|\/+$/g, ''),
      accessKeyId: String(body.accessKeyId || '').trim(), secretAccessKey: body.secretAccessKey ? String(body.secretAccessKey) : cur?.secretAccessKey,
    };
    if (!/^https?:\/\/[\w.-]+(:\d+)?$/.test(c.endpoint)) throw bad('endpoint must look like https://s3.us-east-005.backblazeb2.com');
    if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(c.bucket)) throw bad('invalid bucket name');
    if (!c.accessKeyId || !c.secretAccessKey) throw bad('access key and secret are required');
    // Prove it works before saving: write, read back and delete a small test object.
    const st = s3Storage(c);
    const key = `_meshgate-test/${crypto.randomBytes(6).toString('hex')}`;
    try {
      const payload = Buffer.from('meshgate storage test');
      await st.put(key, require('node:stream').Readable.from([payload]), payload.length);
      const got = await st.get(key);
      const chunks = []; for await (const ch of got.stream) chunks.push(ch);
      if (!Buffer.concat(chunks).equals(payload)) throw new Error('read back different data');
      await st.del(key);
    } catch (e) { throw bad(`could not use this storage: ${e.message}`); }
    db.run("INSERT INTO platform_settings (key, value) VALUES ('backup_storage', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
      JSON.stringify({ ...c, secretAccessKey: secrets.seal(c.secretAccessKey) }));
    audit(null, req.user.email, 'backup.storage', `${c.endpoint}/${c.bucket}`);
    checkStorage().catch(() => {});
    return { ok: true };
  });

  const timer = setInterval(() => { try { staleCheck(); runRetention(); } catch (e) { console.error('backup check failed', e); } }, 10 * 60_000);
  timer.unref();

  // Bytes stored per organization (for billing): every object of every repository. Cached for 6 hours.
  let usageCache = { at: 0, map: new Map() };
  async function usage() {
    if (U.now() - usageCache.at < 6 * 3600_000) return usageCache.map;
    const map = new Map(), repos = new Map();
    let st;
    try { st = storage(); } catch { return map; } // storage not configured
    for (const r of db.all('SELECT id, tenant_id FROM backup_repos')) {
      let bytes = 0;
      for (const type of TYPES) {
        try { for (const o of await st.list(`${r.tenant_id}/${r.id}/${type}/`)) bytes += o.size || 0; } catch { /* skip */ }
      }
      try { bytes += (await st.head(`${r.tenant_id}/${r.id}/config`)) || 0; } catch { /* none */ }
      map.set(r.tenant_id, (map.get(r.tenant_id) || 0) + bytes);
      repos.set(r.id, bytes);
    }
    usageCache = { at: U.now(), map, repos };
    return map;
  }

  return {
    usage,
    rest,
    machinesOf: (tid) => machinesOf(tid, tenantPlans(tid), cachedRepoBytes()),
    staleCheck,
    shutdown: () => { clearInterval(timer); clearInterval(healthTimer); clearTimeout(firstCheck); },
    checkStorage, checkRepos, checkRepo: (id) => checkRepo(db.get('SELECT * FROM backup_repos WHERE id = ?', id)),
    whenRetentionIdle: async () => { while (retentionBusy || retentionQueue.length) await new Promise((r) => setTimeout(r, 50)); },
  };
}

module.exports = { install };
