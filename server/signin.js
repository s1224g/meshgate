'use strict';
/*
 * Security and authentication (Admin → Users and security → Security and authentication).
 *   Two-step sign-in   a 6-digit code from an authenticator app (Microsoft Authenticator, Google Authenticator…)
 *                      after the password; 10 one-use backup codes for a lost phone.
 *   Require it         off / for SBS staff / for everyone. Someone required to use it who hasn't set it up
 *                      can do nothing else after signing in until they do.
 *   Lockout            after N wrong passwords (or codes) for an account, sign-in waits M minutes.
 *   Sign-in lasts      how long a sign-in lasts before asking again.
 * A System Administrator can switch someone's two-step sign-in off (lost phone and no backup codes).
 */
const crypto = require('node:crypto');
const { loadKey, box } = require('./lib/secrets');
const { totp } = require('./vault');

const DEFAULTS = { require: 'off', attempts: 10, lockMinutes: 15, sessionHours: 168 };
const ISSUER = 'SBS Beacon';
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const newSecret = () => { const b = crypto.randomBytes(20); let bits = ''; for (const x of b) bits += x.toString(2).padStart(8, '0'); let s = ''; for (let i = 0; i + 5 <= bits.length; i += 5) s += B32[parseInt(bits.slice(i, i + 5), 2)]; return s; };
const newBackup = () => { const s = crypto.randomBytes(5).toString('hex'); return `${s.slice(0, 5)}-${s.slice(5)}`; };

function install(deps) {
  const { route, db, cfg, requireUser, providerRole, isSysAdmin, HttpError, bad, audit, providerId, U } = deps;
  const master = loadKey(cfg.dbPath);
  const sec = box(Buffer.from(crypto.hkdfSync('sha256', master, Buffer.alloc(0), 'meshgate-signin-v1', 32)));
  const hashCode = (c) => crypto.createHmac('sha256', master).update(`backup:${String(c).toLowerCase().replace(/[^0-9a-f]/g, '')}`).digest('base64');

  // ---------- settings ----------
  function settings() {
    let s = null;
    try { s = JSON.parse(db.get("SELECT value FROM platform_settings WHERE key = 'security'")?.value || 'null'); } catch { /* defaults */ }
    return { ...DEFAULTS, ...(s || {}) };
  }
  const sessionMs = () => settings().sessionHours * 3600_000;
  const isStaff = (u) => !!u.is_superadmin || !!providerRole(u);
  const mfaRow = (uid) => db.get('SELECT * FROM user_mfa WHERE user_id = ?', uid);
  const enabled = (uid) => !!mfaRow(uid)?.enabled_at;
  const required = (u) => { const r = settings().require; return r === 'everyone' || (r === 'staff' && isStaff(u)); };
  // Signed in, but must set up two-step sign-in before doing anything else.
  const mustEnroll = (u) => !!u && required(u) && !enabled(u.id);

  // ---------- lockout (per account, kept in the database so a restart doesn't reset it) ----------
  function lockedFor(email) {
    const r = db.get('SELECT * FROM login_failures WHERE email = ?', email);
    if (!r || !r.locked_until || r.locked_until < U.now()) return 0;
    return Math.ceil((r.locked_until - U.now()) / 60_000);
  }
  function fail(email) {
    const s = settings(); const now = U.now();
    const r = db.get('SELECT * FROM login_failures WHERE email = ?', email);
    const fresh = !r || now - r.first_at > s.lockMinutes * 60_000 || (r.locked_until && r.locked_until < now);
    const count = fresh ? 1 : r.count + 1;
    const locked = count >= s.attempts ? now + s.lockMinutes * 60_000 : null;
    db.run(`INSERT INTO login_failures (email, count, first_at, locked_until) VALUES (?,?,?,?)
      ON CONFLICT(email) DO UPDATE SET count = excluded.count, first_at = excluded.first_at, locked_until = excluded.locked_until`, email, count, fresh ? now : r.first_at, locked);
    if (locked) audit(providerId() || '', email, 'signin.locked', email, `${count} wrong tries; locked ${s.lockMinutes} min`);
  }
  const clear = (email) => db.run('DELETE FROM login_failures WHERE email = ?', email);
  function checkLock(email) {
    const m = lockedFor(email);
    if (m) throw new HttpError(429, `too many wrong tries: this account is locked for ${m} more minute${m === 1 ? '' : 's'}`);
  }

  // ---------- codes ----------
  function checkCode(uid, code) {
    const row = mfaRow(uid);
    if (!row) return false;
    const c = String(code || '').replace(/\s/g, '');
    if (/^\d{6}$/.test(c)) {
      const secret = sec.open(row.secret);
      const step = Math.floor(Date.now() / 30000);
      for (const d of [0, -1, 1]) {
        if (step + d <= (row.last_step || 0)) continue; // each code works once
        if (totp(secret, (step + d) * 30000).code === c) { db.run('UPDATE user_mfa SET last_step = ? WHERE user_id = ?', step + d, uid); return true; }
      }
      return false;
    }
    if (!row.enabled_at) return false;
    const hit = db.get('SELECT rowid FROM user_mfa_backup WHERE user_id = ? AND code_hash = ? AND used_at IS NULL', uid, hashCode(c));
    if (!hit) return false;
    db.run('UPDATE user_mfa_backup SET used_at = ? WHERE rowid = ?', U.now(), hit.rowid);
    return 'backup';
  }
  function newBackupCodes(uid) {
    const codes = Array.from({ length: 10 }, newBackup);
    db.tx(() => {
      db.run('DELETE FROM user_mfa_backup WHERE user_id = ?', uid);
      for (const c of codes) db.run('INSERT INTO user_mfa_backup (user_id, code_hash) VALUES (?,?)', uid, hashCode(c));
    });
    return codes;
  }
  const backupLeft = (uid) => db.get('SELECT COUNT(*) AS c FROM user_mfa_backup WHERE user_id = ? AND used_at IS NULL', uid).c;

  // ---------- sign-in, step 2 ----------
  // Called by the login route once the password is right. Returns null (sign in now) or a step-2 ticket.
  function afterPassword(u) {
    if (!enabled(u.id)) return null;
    const tok = U.token('mfa', 24);
    db.run('DELETE FROM mfa_pending WHERE expires_at < ?', U.now());
    db.run('INSERT INTO mfa_pending (token_hash, user_id, expires_at) VALUES (?,?,?)', U.sha256(tok), u.id, U.now() + 5 * 60_000);
    return tok;
  }
  function finishCode(ticket, code) {
    const p = db.get('SELECT * FROM mfa_pending WHERE token_hash = ?', U.sha256(String(ticket || '')));
    if (!p || p.expires_at < U.now()) throw new HttpError(401, 'that sign-in took too long; enter your password again');
    const u = db.get('SELECT * FROM users WHERE id = ?', p.user_id);
    if (!u) throw new HttpError(401, 'sign-in expired');
    const email = u.email.toLowerCase();
    checkLock(email);
    const ok = checkCode(u.id, code);
    if (!ok) { fail(email); throw new HttpError(401, 'wrong code'); }
    db.run('DELETE FROM mfa_pending WHERE token_hash = ?', U.sha256(String(ticket)));
    clear(email);
    if (ok === 'backup') audit(providerId() || '', u.email, 'signin.backup_code', u.email, `${backupLeft(u.id)} backup codes left`);
    return { user: u, usedBackup: ok === 'backup', backupLeft: backupLeft(u.id) };
  }

  // ---------- your own two-step sign-in ----------
  route('GET', '/api/me/mfa', ({ req }) => {
    const u = requireUser(req);
    return { enabled: enabled(u.id), required: required(u), backupLeft: enabled(u.id) ? backupLeft(u.id) : 0, enabledAt: mfaRow(u.id)?.enabled_at || null };
  });
  // Step 1: a new key (shown as a QR code); it only takes effect once a code from it is entered.
  route('POST', '/api/me/mfa/setup', ({ req }) => {
    const u = requireUser(req);
    if (enabled(u.id)) throw bad('two-step sign-in is already on; switch it off first to move it to a new phone');
    const secret = newSecret();
    db.run(`INSERT INTO user_mfa (user_id, secret, enabled_at, last_step, created_at) VALUES (?,?,NULL,0,?)
      ON CONFLICT(user_id) DO UPDATE SET secret = excluded.secret, enabled_at = NULL, last_step = 0, created_at = excluded.created_at`, u.id, sec.seal(secret), U.now());
    const label = `${encodeURIComponent(ISSUER)}:${encodeURIComponent(u.email)}`;
    return { secret: secret.replace(/(.{4})/g, '$1 ').trim(), uri: `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(ISSUER)}&algorithm=SHA1&digits=6&period=30` };
  });
  route('POST', '/api/me/mfa/enable', ({ req, body }) => {
    const u = requireUser(req);
    const row = mfaRow(u.id);
    if (!row) throw bad('start the setup first');
    if (row.enabled_at) throw bad('two-step sign-in is already on');
    if (!checkCode(u.id, body.code)) throw bad('that code doesn\'t match: check the phone\'s time is set automatically, and enter the newest code');
    db.run('UPDATE user_mfa SET enabled_at = ? WHERE user_id = ?', U.now(), u.id);
    audit(providerId() || '', u.email, 'signin.mfa', u.email, 'two-step sign-in turned on');
    return { ok: true, backupCodes: newBackupCodes(u.id) };
  });
  route('POST', '/api/me/mfa/backup-codes', ({ req, body }) => {
    const u = requireUser(req);
    if (!enabled(u.id)) throw bad('two-step sign-in is off');
    if (!checkCode(u.id, body.code)) throw bad('wrong code');
    audit(providerId() || '', u.email, 'signin.mfa', u.email, 'new backup codes');
    return { backupCodes: newBackupCodes(u.id) };
  });
  route('POST', '/api/me/mfa/disable', ({ req, body }) => {
    const u = requireUser(req);
    if (!enabled(u.id)) return { ok: true };
    if (required(u)) throw new HttpError(403, 'your organization requires two-step sign-in, so it can\'t be switched off');
    const full = db.get('SELECT password_hash FROM users WHERE id = ?', u.id);
    if (!U.verifyPassword(String(body.password || ''), full.password_hash)) throw bad('wrong password');
    if (!checkCode(u.id, body.code)) throw bad('wrong code');
    db.run('DELETE FROM user_mfa WHERE user_id = ?', u.id);
    db.run('DELETE FROM user_mfa_backup WHERE user_id = ?', u.id);
    audit(providerId() || '', u.email, 'signin.mfa', u.email, 'two-step sign-in turned off');
    return { ok: true };
  });

  // ---------- System Administrators ----------
  const requireSys = (req) => { const u = requireUser(req); if (!isSysAdmin(u)) throw new HttpError(403, 'only a System Administrator can change this'); return u; };
  route('GET', '/api/platform/security', ({ req }) => {
    requireSys(req);
    const people = db.all("SELECT u.id, u.email, u.name, u.is_superadmin, m.enabled_at FROM users u LEFT JOIN user_mfa m ON m.user_id = u.id WHERE u.id != 'usr_automation' ORDER BY u.email");
    const list = people.map((p) => ({ id: p.id, email: p.email, name: p.name, staff: isStaff(p), mfa: !!p.enabled_at, lockedMinutes: lockedFor(p.email.toLowerCase()) }));
    return { settings: settings(), people: list };
  });
  route('PUT', '/api/platform/security', ({ req, body }) => {
    const u = requireSys(req);
    const cur = settings();
    const n = (v, min, max, name) => { const x = Math.round(Number(v)); if (!(x >= min && x <= max)) throw bad(`${name} must be ${min}–${max}`); return x; };
    const next = {
      require: body.require === undefined ? cur.require : String(body.require),
      attempts: body.attempts === undefined ? cur.attempts : n(body.attempts, 3, 50, 'wrong tries before lockout'),
      lockMinutes: body.lockMinutes === undefined ? cur.lockMinutes : n(body.lockMinutes, 1, 1440, 'lockout minutes'),
      sessionHours: body.sessionHours === undefined ? cur.sessionHours : n(body.sessionHours, 1, 24 * 90, 'sign-in hours'),
    };
    if (!['off', 'staff', 'everyone'].includes(next.require)) throw bad('require must be off, staff or everyone');
    // Don't lock yourself out: you need it on yourself before requiring it of your own kind.
    if (next.require !== 'off' && !enabled(u.id) && (next.require === 'everyone' || isStaff(u))) {
      throw bad('turn on two-step sign-in for yourself first (My account → Two-step sign-in), then require it');
    }
    db.run("INSERT INTO platform_settings (key, value) VALUES ('security', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", JSON.stringify(next));
    audit(providerId() || '', u.email, 'security.settings', '', JSON.stringify(next));
    return { settings: next };
  });
  route('POST', '/api/platform/security/:uid/reset-mfa', ({ req, p }) => {
    const u = requireSys(req);
    const who = db.get('SELECT id, email FROM users WHERE id = ?', p.uid);
    if (!who) throw new HttpError(404, 'person not found');
    db.run('DELETE FROM user_mfa WHERE user_id = ?', who.id);
    db.run('DELETE FROM user_mfa_backup WHERE user_id = ?', who.id);
    db.run('DELETE FROM sessions WHERE user_id = ?', who.id);
    audit(providerId() || '', u.email, 'signin.mfa', who.email, 'two-step sign-in reset by an administrator');
    return { ok: true };
  });
  route('POST', '/api/platform/security/:uid/unlock', ({ req, p }) => {
    const u = requireSys(req);
    const who = db.get('SELECT email FROM users WHERE id = ?', p.uid);
    if (!who) throw new HttpError(404, 'person not found');
    clear(who.email.toLowerCase());
    audit(providerId() || '', u.email, 'signin.unlock', who.email, 'unlocked');
    return { ok: true };
  });

  return { settings, sessionMs, afterPassword, finishCode, mustEnroll, checkLock, fail, clear, enabled };
}

module.exports = { install };
