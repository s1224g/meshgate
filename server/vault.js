'use strict';
/*
 * Password vault: credentials for each customer (tenant_id) and for the provider itself (global, tenant_id NULL).
 *
 * - Technicians only (the provider's admins and the platform admin). Customers never see it.
 * - Secrets (password, notes, one-time-code key, old passwords) are encrypted with AES-256-GCM under a key derived
 *   from the server's secret key (secret.key, outside the database), so a copy of the database alone reveals nothing.
 * - The vault must be unlocked with your own sign-in password; it locks again after 30 minutes without use.
 * - Every reveal, copy, change and delete is written to the vault's access log.
 */
const crypto = require('node:crypto');
const { loadKey, box } = require('./lib/secrets');

const VALID_KINDS = ['login', 'note', 'wifi', 'server', 'license'];
const UNLOCK_MS = 30 * 60_000;
const HISTORY_KEEP = 10;

// ---- one-time codes (RFC 6238 TOTP)
function base32(s) {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = String(s).toUpperCase().replace(/[\s=-]/g, '');
  let bits = '';
  for (const ch of clean) { const v = A.indexOf(ch); if (v < 0) throw new Error('not base32'); bits += v.toString(2).padStart(5, '0'); }
  const out = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}
// Accepts a bare key ("JBSW Y3DP …") or an otpauth:// link (from the QR code).
function parseTotp(input) {
  const s = String(input || '').trim();
  if (!s) return null;
  let secret = s, digits = 6, period = 30, algo = 'sha1';
  if (/^otpauth:\/\//i.test(s)) {
    const u = new URL(s);
    secret = u.searchParams.get('secret') || '';
    digits = +u.searchParams.get('digits') || 6;
    period = +u.searchParams.get('period') || 30;
    algo = (u.searchParams.get('algorithm') || 'SHA1').toLowerCase();
  }
  if (![6, 7, 8].includes(digits) || period < 10 || period > 300 || !['sha1', 'sha256', 'sha512'].includes(algo)) throw new Error('unsupported one-time-code settings');
  const key = base32(secret);
  if (key.length < 10) throw new Error('that one-time-code key is too short');
  return { key, digits, period, algo };
}
function totp(input, at = Date.now()) {
  const t = parseTotp(input);
  const counter = Math.floor(at / 1000 / t.period);
  const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(counter));
  const hm = crypto.createHmac(t.algo, t.key).update(msg).digest();
  const o = hm[hm.length - 1] & 15;
  const n = (hm.readUInt32BE(o) & 0x7fffffff) % 10 ** t.digits;
  return { code: String(n).padStart(t.digits, '0'), remaining: t.period - (Math.floor(at / 1000) % t.period), period: t.period };
}

// ---- password strength 0 (very weak) … 4 (strong)
const COMMON = /^(password|passw0rd|letmein|welcome|admin|qwerty|abc123|iloveyou|monkey|dragon|123456|111111|changeme|summer|winter|spring|fall)/i;
function strength(pw) {
  if (!pw) return null;
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(pw)).length;
  let score = pw.length >= 16 ? 3 : pw.length >= 12 ? 2 : pw.length >= 9 ? 1 : 0;
  if (classes >= 3) score++;
  if (classes <= 1 && pw.length < 20) score--;
  if (COMMON.test(pw) || /^(.)\1+$/.test(pw) || /^\d+$/.test(pw)) score = 0;
  return Math.max(0, Math.min(4, score));
}

function install(deps) {
  const { route, db, cfg, requireUser, providerId, providerRole, HttpError, bad, audit, clientIp, sessionHash, U } = deps;
  const master = loadKey(cfg.dbPath);
  const vkey = Buffer.from(crypto.hkdfSync('sha256', master, Buffer.alloc(0), 'meshgate-vault-v1', 32));
  const sec = box(vkey);
  const fingerprint = (pw) => (pw ? crypto.createHmac('sha256', vkey).update(`pw:${pw}`).digest('base64').slice(0, 22) : null);
  const str = (v, n) => String(v ?? '').slice(0, n);
  const unlockTries = new Map();

  const isTech = (u) => !!u.is_superadmin || !!providerRole(u);
  const isOwner = (u) => !!u.is_superadmin || providerRole(u) === 'owner';
  function requireTech(req) {
    const u = requireUser(req);
    if (!isTech(u)) throw new HttpError(403, 'only technicians can use the password vault');
    return u;
  }
  // Unlocked for this browser session? Each use keeps it open for another 30 minutes.
  function unlockedUntil(req) {
    const h = sessionHash(req);
    const r = h && db.get('SELECT until FROM vault_unlocks WHERE token_hash = ?', h);
    return r && r.until > U.now() ? r.until : 0;
  }
  function requireUnlocked(req) {
    const u = requireTech(req);
    if (!unlockedUntil(req)) throw new HttpError(423, 'the vault is locked');
    db.run('UPDATE vault_unlocks SET until = ? WHERE token_hash = ?', U.now() + UNLOCK_MS, sessionHash(req));
    return u;
  }
  const who = (u) => u.name || u.email;
  const log = (req, u, item, action, field = '') => db.run(
    'INSERT INTO vault_log (id, item_id, item_name, tenant_id, actor, action, field, ip, created_at) VALUES (?,?,?,?,?,?,?,?,?)',
    U.id('vlg'), item?.id || null, item?.name || '', item?.tenant_id ?? null, u.email, action, field, clientIp(req), U.now());

  const tenantName = (tid) => (tid ? db.get('SELECT name FROM tenants WHERE id = ?', tid)?.name || '' : '');
  function getItem(id) {
    const it = db.get('SELECT * FROM vault_items WHERE id = ?', id);
    if (!it) throw new HttpError(404, 'item not found');
    return it;
  }
  function reusedSet() {
    return new Set(db.all('SELECT pw_fp FROM vault_items WHERE pw_fp IS NOT NULL GROUP BY pw_fp HAVING COUNT(*) > 1').map((r) => r.pw_fp));
  }
  const OLD_MS = 365 * 86400_000;
  function publicItem(it, reused) {
    return {
      id: it.id, tenantId: it.tenant_id, customer: tenantName(it.tenant_id), kind: it.kind, name: it.name, folder: it.folder, url: it.url, username: it.username,
      tags: it.tags ? it.tags.split(',').filter(Boolean) : [], hasPassword: !!it.secret_password, hasNotes: !!it.secret_notes, hasTotp: !!it.secret_totp,
      strength: it.pw_score, reused: !!(it.pw_fp && reused.has(it.pw_fp)), old: !!(it.secret_password && U.now() - it.pw_changed_at > OLD_MS),
      pwChangedAt: it.pw_changed_at, createdBy: it.created_by, updatedBy: it.updated_by, createdAt: it.created_at, updatedAt: it.updated_at,
      history: db.get('SELECT COUNT(*) AS n FROM vault_history WHERE item_id = ?', it.id).n,
    };
  }

  // ---------- lock / unlock ----------
  route('GET', '/api/vault/status', ({ req }) => {
    requireTech(req);
    const until = unlockedUntil(req);
    return { unlocked: !!until, until: until || null, lockAfterMs: UNLOCK_MS, canExport: isOwner(req.user) };
  });
  route('POST', '/api/vault/unlock', ({ req, body }) => {
    const u = requireTech(req);
    const now = U.now(), tries = (unlockTries.get(u.id) || []).filter((t) => now - t < 10 * 60_000);
    if (tries.length >= 5) throw new HttpError(429, 'too many wrong passwords — try again in a few minutes');
    const row = db.get('SELECT password_hash FROM users WHERE id = ?', u.id);
    if (!row?.password_hash || !U.verifyPassword(String(body.password || ''), row.password_hash)) {
      tries.push(now); unlockTries.set(u.id, tries);
      log(req, u, null, 'unlock_failed');
      throw new HttpError(400, 'wrong password'); // not 401: that would sign the browser out
    }
    unlockTries.delete(u.id);
    db.run('DELETE FROM vault_unlocks WHERE until < ?', now);
    db.run('INSERT INTO vault_unlocks (token_hash, user_id, until) VALUES (?,?,?) ON CONFLICT(token_hash) DO UPDATE SET until = excluded.until', sessionHash(req), u.id, now + UNLOCK_MS);
    log(req, u, null, 'unlock');
    return { unlocked: true, until: now + UNLOCK_MS };
  });
  route('POST', '/api/vault/lock', ({ req }) => {
    requireTech(req);
    db.run('DELETE FROM vault_unlocks WHERE token_hash = ?', sessionHash(req));
    return { unlocked: false };
  });

  // ---------- items ----------
  // scope: all | global | <tenant id> (include=global adds the global items to a customer's).
  route('GET', '/api/vault', ({ req, url }) => {
    requireUnlocked(req);
    const q = url.searchParams, where = [], args = [];
    const scope = q.get('scope') || 'all';
    if (scope === 'global') where.push('tenant_id IS NULL');
    else if (scope !== 'all') { where.push(q.get('include') === 'global' ? '(tenant_id = ? OR tenant_id IS NULL)' : 'tenant_id = ?'); args.push(scope); }
    if (q.get('folder')) { where.push('folder = ?'); args.push(q.get('folder')); }
    const text = (q.get('q') || '').trim().toLowerCase();
    for (const w of text ? text.split(/\s+/).slice(0, 8) : []) {
      const like = `%${w.replace(/[%_]/g, '')}%`;
      where.push('(lower(name) LIKE ? OR lower(username) LIKE ? OR lower(url) LIKE ? OR lower(folder) LIKE ? OR lower(tags) LIKE ?)');
      args.push(like, like, like, like, like);
    }
    const rows = db.all(`SELECT * FROM vault_items ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY lower(name) LIMIT 2000`, ...args);
    const reused = reusedSet();
    let items = rows.map((r) => publicItem(r, reused));
    const flag = q.get('flag');
    if (flag === 'weak') items = items.filter((i) => i.strength != null && i.strength <= 1);
    else if (flag === 'reused') items = items.filter((i) => i.reused);
    else if (flag === 'old') items = items.filter((i) => i.old);
    const folders = [...new Set(rows.map((r) => r.folder).filter(Boolean))].sort((a, b) => a.localeCompare(b));
    return { items, folders };
  });

  function readItem(b, cur) {
    const name = str(b.name ?? cur?.name, 200).trim();
    if (!name) throw bad('give the item a name');
    let tenantId = b.tenantId !== undefined ? (b.tenantId || null) : cur ? cur.tenant_id : null;
    if (tenantId && !db.get('SELECT 1 FROM tenants WHERE id = ?', String(tenantId))) throw bad('unknown customer');
    const kind = ['login', 'note', 'wifi', 'server', 'license'].includes(b.kind ?? cur?.kind) ? (b.kind ?? cur?.kind) : 'login';
    const tags = (Array.isArray(b.tags) ? b.tags : String(b.tags ?? cur?.tags ?? '').split(',')).map((t) => String(t).trim().slice(0, 40)).filter(Boolean).slice(0, 20);
    let url = str(b.url ?? cur?.url ?? '', 500).trim();
    if (/^\s*(javascript|data|vbscript):/i.test(url)) throw bad('that address is not allowed');
    const out = { name, tenantId: tenantId ? String(tenantId) : null, kind, url, folder: str(b.folder ?? cur?.folder ?? '', 80).trim(), username: str(b.username ?? cur?.username ?? '', 300), tags: [...new Set(tags)].join(',') };
    // Secrets: only changed when sent (undefined = keep).
    if (b.password !== undefined) out.password = str(b.password, 1000);
    if (b.notes !== undefined) out.notes = str(b.notes, 20000);
    if (b.totp !== undefined) {
      out.totp = String(b.totp || '').trim();
      if (out.totp) { try { totp(out.totp); } catch (e) { throw bad(`one-time code: ${e.message}`); } }
    }
    return out;
  }

  route('POST', '/api/vault', ({ req, body }) => {
    const u = requireUnlocked(req);
    const v = readItem(body);
    const id = U.id('vlt'), now = U.now();
    db.run(`INSERT INTO vault_items (id, tenant_id, kind, name, folder, url, username, tags, secret_password, secret_notes, secret_totp, pw_score, pw_fp, pw_changed_at, created_by, updated_by, created_at, updated_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, v.tenantId, v.kind, v.name, v.folder, v.url, v.username, v.tags,
    sec.seal(v.password), sec.seal(v.notes), sec.seal(v.totp), strength(v.password), fingerprint(v.password), now, who(u), who(u), now, now);
    const it = getItem(id);
    log(req, u, it, 'create');
    audit(v.tenantId || providerId() || null, u.email, 'vault.create', v.name);
    return publicItem(it, reusedSet());
  }, { maxBody: 100_000 });

  route('PATCH', '/api/vault/:id', ({ req, p, body }) => {
    const u = requireUnlocked(req);
    const cur = getItem(p.id);
    const v = readItem(body, cur);
    const now = U.now();
    db.tx(() => {
      db.run('UPDATE vault_items SET tenant_id = ?, kind = ?, name = ?, folder = ?, url = ?, username = ?, tags = ?, updated_by = ?, updated_at = ? WHERE id = ?',
        v.tenantId, v.kind, v.name, v.folder, v.url, v.username, v.tags, who(u), now, cur.id);
      if (v.password !== undefined && v.password !== sec.open(cur.secret_password)) {
        if (cur.secret_password) {
          db.run('INSERT INTO vault_history (id, item_id, secret_password, changed_by, changed_at) VALUES (?,?,?,?,?)', U.id('vlh'), cur.id, cur.secret_password, who(u), now);
          const extra = db.all('SELECT id FROM vault_history WHERE item_id = ? ORDER BY changed_at DESC LIMIT -1 OFFSET ?', cur.id, HISTORY_KEEP);
          for (const r of extra) db.run('DELETE FROM vault_history WHERE id = ?', r.id);
        }
        db.run('UPDATE vault_items SET secret_password = ?, pw_score = ?, pw_fp = ?, pw_changed_at = ? WHERE id = ?', sec.seal(v.password), strength(v.password), fingerprint(v.password), now, cur.id);
        log(req, u, cur, 'change', 'password');
      }
      if (v.notes !== undefined) db.run('UPDATE vault_items SET secret_notes = ? WHERE id = ?', sec.seal(v.notes), cur.id);
      if (v.totp !== undefined) db.run('UPDATE vault_items SET secret_totp = ? WHERE id = ?', sec.seal(v.totp), cur.id);
    });
    const it = getItem(cur.id);
    log(req, u, it, 'edit');
    audit(v.tenantId || providerId() || null, u.email, 'vault.update', v.name);
    return publicItem(it, reusedSet());
  }, { maxBody: 100_000 });

  route('DELETE', '/api/vault/:id', ({ req, p }) => {
    const u = requireUnlocked(req);
    const cur = getItem(p.id);
    db.run('DELETE FROM vault_items WHERE id = ?', cur.id);
    log(req, u, cur, 'delete');
    audit(cur.tenant_id || providerId() || null, u.email, 'vault.delete', cur.name);
    return { ok: true };
  });

  // Show or copy one secret. why: reveal | copy (only changes the log entry).
  route('POST', '/api/vault/:id/secret', ({ req, p, body }) => {
    const u = requireUnlocked(req);
    const it = getItem(p.id);
    const field = String(body.field);
    const how = body.why === 'copy' ? 'copy' : 'reveal';
    let out;
    if (field === 'password') out = { value: sec.open(it.secret_password) };
    else if (field === 'notes') out = { value: sec.open(it.secret_notes) };
    else if (field === 'totp') {
      const k = sec.open(it.secret_totp);
      if (!k) throw bad('this item has no one-time code');
      out = totp(k);
    } else if (field === 'totpKey') out = { value: sec.open(it.secret_totp) };
    else throw bad('unknown field');
    log(req, u, it, how, field);
    return out;
  });

  route('GET', '/api/vault/:id/history', ({ req, p }) => {
    requireUnlocked(req);
    const it = getItem(p.id);
    return { history: db.all('SELECT id, changed_by, changed_at FROM vault_history WHERE item_id = ? ORDER BY changed_at DESC', it.id).map((h) => ({ id: h.id, by: h.changed_by, at: h.changed_at })) };
  });
  route('POST', '/api/vault/:id/history/:hid', ({ req, p }) => {
    const u = requireUnlocked(req);
    const it = getItem(p.id);
    const h = db.get('SELECT * FROM vault_history WHERE id = ? AND item_id = ?', p.hid, it.id);
    if (!h) throw new HttpError(404, 'not found');
    log(req, u, it, 'reveal', 'old password');
    return { value: sec.open(h.secret_password) };
  });

  // Who looked at what. scope like the list; item=<id> for one item.
  route('GET', '/api/vault/log', ({ req, url }) => {
    requireUnlocked(req);
    const q = url.searchParams, where = [], args = [];
    const scope = q.get('scope') || 'all';
    if (scope === 'global') where.push('tenant_id IS NULL');
    else if (scope !== 'all') { where.push('tenant_id = ?'); args.push(scope); }
    if (q.get('item')) { where.push('item_id = ?'); args.push(q.get('item')); }
    return {
      log: db.all(`SELECT * FROM vault_log ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY created_at DESC LIMIT 1000`, ...args)
        .map((r) => ({ at: r.created_at, actor: r.actor, action: r.action, field: r.field, item: r.item_name, itemId: r.item_id, customer: tenantName(r.tenant_id), ip: r.ip })),
    };
  });

  // Export (owners only): a LastPass-format CSV with every secret in plain text, so it can be imported anywhere.
  // Asks for the password again even though the vault is unlocked.
  route('POST', '/api/vault/export', ({ req, res, body }) => {
    const u = requireUnlocked(req);
    if (!isOwner(u)) throw new HttpError(403, 'only owners can export the vault');
    const row = db.get('SELECT password_hash FROM users WHERE id = ?', u.id);
    if (!row?.password_hash || !U.verifyPassword(String(body.password || ''), row.password_hash)) {
      log(req, u, null, 'export_failed');
      throw new HttpError(400, 'wrong password');
    }
    const scope = String(body.scope || 'all');
    const where = scope === 'global' ? 'WHERE tenant_id IS NULL' : scope === 'all' ? '' : 'WHERE tenant_id = ?';
    const items = db.all(`SELECT * FROM vault_items ${where} ORDER BY tenant_id IS NOT NULL, lower(name)`, ...(where.includes('?') ? [scope] : []));
    const cell = (v) => {
      const x = String(v ?? ''); // exactly as stored (no formula escaping: it would change passwords that start with = or -)
      return /[",\r\n]/.test(x) ? `"${x.replace(/"/g, '""')}"` : x;
    };
    const lines = [['url', 'username', 'password', 'totp', 'extra', 'name', 'grouping', 'fav', 'customer', 'type'].join(',')];
    for (const it of items) {
      const name = tenantName(it.tenant_id);
      lines.push([it.kind === 'note' && !it.url ? 'http://sn' : it.url, it.username, sec.open(it.secret_password), sec.open(it.secret_totp), sec.open(it.secret_notes), it.name, it.folder, 0, name || 'Global', it.kind].map(cell).join(','));
    }
    const label = scope === 'all' ? 'all' : scope === 'global' ? 'global' : (tenantName(scope) || 'customer').replace(/[^\w-]+/g, '-');
    log(req, u, { id: null, name: `${items.length} items (${scope === 'all' ? 'everything' : scope === 'global' ? 'global' : tenantName(scope)})`, tenant_id: ['all', 'global'].includes(scope) ? null : scope }, 'export');
    audit(['all', 'global'].includes(scope) ? providerId() || null : scope, u.email, 'vault.export', `${items.length} items`);
    const csv = Buffer.from(`\ufeff${lines.join('\r\n')}\r\n`, 'utf8');
    res.writeHead(200, { 'content-type': 'text/csv; charset=utf-8', 'content-length': csv.length, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
      'content-disposition': `attachment; filename="vault-${label}-${new Date().toISOString().slice(0, 10)}.csv"` });
    res.end(csv);
    return undefined;
  });

  // Import from LastPass (or any CSV with url, username, password, totp, extra, name, grouping columns), parsed in the browser.
  route('POST', '/api/vault/import', ({ req, body }) => {
    const u = requireUnlocked(req);
    const tenantId = body.tenantId || null;
    if (tenantId && !db.get('SELECT 1 FROM tenants WHERE id = ?', String(tenantId))) throw bad('unknown customer');
    const rows = Array.isArray(body.items) ? body.items.slice(0, 5000) : [];
    if (!rows.length) throw bad('nothing to import');
    let added = 0;
    const skipped = [];
    db.tx(() => {
      for (const [i, r] of rows.entries()) {
        const url = String(r.url || '').trim();
        const name = String(r.name || '').trim() || url.replace(/^https?:\/\//, '').split('/')[0] || `Imported item ${i + 1}`;
        let t = String(r.totp || '').trim();
        if (t) { try { totp(t); } catch { t = ''; skipped.push(`${name}: one-time code key not understood (left out)`); } }
        let v;
        try { v = readItem({ name, tenantId, url: url === 'http://sn' ? '' : url, username: r.username, password: r.password, notes: r.notes, folder: r.folder, kind: VALID_KINDS.includes(r.kind) ? r.kind : url === 'http://sn' ? 'note' : 'login', totp: t }); } catch (e) { skipped.push(`${name}: ${e.message}`); continue; }
        const id = U.id('vlt'), now = U.now();
        db.run(`INSERT INTO vault_items (id, tenant_id, kind, name, folder, url, username, tags, secret_password, secret_notes, secret_totp, pw_score, pw_fp, pw_changed_at, created_by, updated_by, created_at, updated_at)
          VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, v.tenantId, v.kind, v.name, v.folder, v.url, v.username, '',
        sec.seal(v.password), sec.seal(v.notes), sec.seal(v.totp), strength(v.password), fingerprint(v.password), now, who(u), who(u), now, now);
        added++;
      }
    });
    log(req, u, { id: null, name: `${added} items`, tenant_id: tenantId }, 'import');
    audit(tenantId || providerId() || null, u.email, 'vault.import', `${added} items`);
    return { added, skipped };
  }, { maxBody: 20 * 1024 * 1024 });
}

module.exports = { install, totp, strength, parseTotp };
