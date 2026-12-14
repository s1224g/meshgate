'use strict';
/*
 * Per-customer Windows installer (.msi).
 *
 * Each organization gets one long-lived, reusable enrollment key for its
 * installer, stored encrypted so the same installer can be downloaded again.
 * "New installer key" revokes it (old .msi files stop enrolling new PCs; PCs
 * already enrolled are not affected) and makes a new one.
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { loadKey, box } = require('./lib/secrets');
const { buildMsi, guidFrom } = require('./lib/msi');

const KEY_LIFETIME_MS = 10 * 365 * 86400_000;
const AGENT_DIR = path.join(__dirname, '..', 'agent');

function install(deps) {
  const { route, db, cfg, requireRole, HttpError, audit, U, setKeyFeatures, keyFeatures, cleanFeatures, canChangeServices } = deps;
  const secrets = box(loadKey(cfg.dbPath));
  const tools = cfg.msiTools || {};
  const cacheDir = cfg.installerCache || path.join(path.dirname(cfg.dbPath === ':memory:' ? path.join(__dirname, '..', 'data', 'x') : cfg.dbPath), 'installers');
  const building = new Map();

  function toolsAvailable() {
    try { execFileSync(tools.wixl || 'wixl', ['--version'], { stdio: 'ignore', timeout: 10_000 }); return true; } catch { return false; }
  }
  let haveTools = null;
  const available = () => (haveTools ??= toolsAvailable());

  function current(tid) {
    const row = db.get(`SELECT i.*, k.revoked, k.prefix, k.used_count FROM installer_keys i JOIN auth_keys k ON k.id = i.key_id WHERE i.tenant_id = ?`, tid);
    return row && !row.revoked ? row : null;
  }
  function createKey(tid, user, features = []) {
    const key = U.token('mgk', 24);
    const keyId = U.id('key');
    db.run(`INSERT INTO auth_keys (id, tenant_id, key_hash, prefix, description, reusable, ephemeral, tags, created_by, expires_at, created_at)
      VALUES (?,?,?,?,'Windows installer (.msi)',1,0,'[]',?,?,?)`, keyId, tid, U.sha256(key), key.slice(0, 12), user.id, U.now() + KEY_LIFETIME_MS, U.now());
    db.run(`INSERT INTO installer_keys (tenant_id, key_id, key_enc, created_by, created_at) VALUES (?,?,?,?,?)
      ON CONFLICT (tenant_id) DO UPDATE SET key_id = excluded.key_id, key_enc = excluded.key_enc, created_by = excluded.created_by, created_at = excluded.created_at`,
    tid, keyId, secrets.seal(key), user.email, U.now());
    setKeyFeatures(keyId, features); // what devices from this installer start with
    return current(tid);
  }
  const serverUrl = (req) => cfg.publicUrl || `${cfg.trustProxy && req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http'}://${String(req.headers.host || '').replace(/[^A-Za-z0-9.:[\]-]/g, '')}`;
  const fileName = (t) => `SBS-Command-Center-${String(t.slug || t.name).replace(/[^A-Za-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'agent'}.msi`;

  route('GET', '/api/t/:tid/installer', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    const k = current(p.tid);
    return {
      available: available(),
      key: k && { prefix: k.prefix, createdAt: k.created_at, createdBy: k.created_by, enrolled: k.used_count },
      features: k ? keyFeatures(k.key_id) : [],
    };
  });

  // Which switches devices from this installer start with (existing installers pick this up too: the key is the same).
  route('PUT', '/api/t/:tid/installer/features', ({ req, p, body }) => {
    requireRole(req, p.tid, 'admin');
    const on = cleanFeatures(body.features);
    if (on.some((f) => f !== 'vpn') && !canChangeServices(req.user, p.tid)) throw new HttpError(403, 'only technicians choose paid services for new devices');
    const k = current(p.tid) || createKey(p.tid, req.user, on);
    setKeyFeatures(k.key_id, on);
    audit(p.tid, req.user.email, 'installer.features', 'Windows installer (.msi)', { features: on });
    return { features: on };
  });

  route('POST', '/api/t/:tid/installer/rotate', ({ req, p }) => {
    requireRole(req, p.tid, 'admin');
    const old = current(p.tid);
    if (old) db.run('UPDATE auth_keys SET revoked = 1 WHERE id = ?', old.key_id);
    const k = createKey(p.tid, req.user, old ? keyFeatures(old.key_id) : []);
    audit(p.tid, req.user.email, 'installer.rotate', 'Windows installer key', old ? 'the previous installer no longer enrolls new PCs' : 'created');
    return { prefix: k.prefix, createdAt: k.created_at };
  });

  // Downloads stream the file; errors come back as JSON like the rest of the API.
  route('GET', '/api/t/:tid/installer/windows.msi', async ({ req, res, p }) => {
    requireRole(req, p.tid, 'admin');
    if (!available()) throw new HttpError(503, 'this server cannot build installers yet: install msitools and wixl (the hosting installer does this: bash /opt/meshgate/deploy/install.sh)');
    const t = db.get('SELECT id, name, slug FROM tenants WHERE id = ?', p.tid);
    const k = current(p.tid) || createKey(p.tid, req.user);
    const server = serverUrl(req);
    const files = { 'install.ps1': path.join(AGENT_DIR, 'install.ps1'), 'uninstall.ps1': path.join(AGENT_DIR, 'uninstall.ps1'), 'logo.ico': path.join(AGENT_DIR, 'logo.ico') };
    // Cache per key, server address, customer name and installer contents.
    const h = crypto.createHash('sha256').update(JSON.stringify([k.key_id, server, t.name]));
    for (const f of Object.values(files)) h.update(fs.readFileSync(f));
    const cached = path.join(cacheDir, `${t.id}-${h.digest('hex').slice(0, 16)}.msi`);
    if (!fs.existsSync(cached)) {
      if (!building.has(cached)) {
        building.set(cached, (async () => {
          const msi = await buildMsi({ tools, server, authKey: secrets.open(k.key_enc), customer: t.name, upgradeCode: guidFrom(`sbs-command-center/${t.id}`), files });
          fs.mkdirSync(cacheDir, { recursive: true });
          for (const f of fs.readdirSync(cacheDir)) if (f.startsWith(`${t.id}-`)) fs.rmSync(path.join(cacheDir, f), { force: true }); // older builds
          fs.writeFileSync(`${cached}.tmp`, msi, { mode: 0o600 });
          fs.renameSync(`${cached}.tmp`, cached);
        })().finally(() => building.delete(cached)));
      }
      try { await building.get(cached); } catch (e) { throw new HttpError(500, `could not build the installer: ${e.message}`); }
    }
    audit(p.tid, req.user.email, 'installer.download', 'Windows installer (.msi)');
    res.writeHead(200, { 'content-type': 'application/x-msi', 'content-disposition': `attachment; filename="${fileName(t)}"`, 'content-length': fs.statSync(cached).size, 'cache-control': 'no-store' });
    fs.createReadStream(cached).pipe(res);
    return undefined;
  });

  return { available };
}

module.exports = { install };
