'use strict';
/*
 * Push notifications to technicians' phones (the installed Beacon app) and browsers: Web Push with VAPID
 * (RFC 8292) and aes128gcm encryption (RFC 8291), using Node's own crypto — no outside packages.
 * What gets pushed: a ticket assigned to you; a new ticket for one of your groups; a customer replied to your
 * ticket; someone @mentioned you in a note; a critical alert; SLA warnings. Each person picks the kinds,
 * and quiet hours (critical alerts can still come through).
 */
const crypto = require('node:crypto');

const KINDS = ['assigned', 'group', 'reply', 'mention', 'alert', 'sla'];
const DEFAULT_PREFS = { assigned: true, group: true, reply: true, mention: true, alert: true, sla: true, quiet: { on: false, start: '22:00', end: '07:00', tz: 'America/New_York', alertsAnyway: true } };
const b64u = (buf) => Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64');
const hmac = (key, data) => crypto.createHmac('sha256', key).update(data).digest();

// RFC 8291: encrypt one message for one subscription.
function encrypt(payload, p256dh, auth) {
  const uaPub = unb64u(p256dh), authSecret = unb64u(auth);
  if (uaPub.length !== 65 || authSecret.length !== 16) throw new Error('bad subscription keys');
  const ecdh = crypto.createECDH('prime256v1'); ecdh.generateKeys();
  const asPub = ecdh.getPublicKey();
  const shared = ecdh.computeSecret(uaPub);
  const prkKey = hmac(authSecret, shared);
  const ikm = hmac(prkKey, Buffer.concat([Buffer.from('WebPush: info\0'), uaPub, asPub, Buffer.from([1])]));
  const salt = crypto.randomBytes(16);
  const prk = hmac(salt, ikm);
  const cek = hmac(prk, Buffer.concat([Buffer.from('Content-Encoding: aes128gcm\0'), Buffer.from([1])])).subarray(0, 16);
  const nonce = hmac(prk, Buffer.concat([Buffer.from('Content-Encoding: nonce\0'), Buffer.from([1])])).subarray(0, 12);
  const c = crypto.createCipheriv('aes-128-gcm', cek, nonce);
  const ct = Buffer.concat([c.update(Buffer.concat([Buffer.from(payload), Buffer.from([2])])), c.final(), c.getAuthTag()]);
  const rs = Buffer.alloc(4); rs.writeUInt32BE(4096);
  return Buffer.concat([salt, rs, Buffer.from([65]), asPub, ct]);
}

function install(deps) {
  const { route, db, cfg, requireUser, providerRole, HttpError, bad, U, bus } = deps;
  const fetchImpl = deps.fetch || globalThis.fetch;

  // The server's VAPID key pair (made once, kept in the database).
  function vapid() {
    const row = db.get("SELECT value FROM platform_settings WHERE key = 'vapid_keys'");
    if (row) { try { return JSON.parse(row.value); } catch { /* remake */ } }
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const j = publicKey.export({ format: 'jwk' });
    const v = { pub: b64u(Buffer.concat([Buffer.from([4]), unb64u(j.x), unb64u(j.y)])), jwk: privateKey.export({ format: 'jwk' }) };
    db.run('INSERT INTO platform_settings (key, value) VALUES (?,?) ON CONFLICT (key) DO UPDATE SET value = excluded.value', 'vapid_keys', JSON.stringify(v));
    return v;
  }
  function vapidHeader(endpoint) {
    const v = vapid();
    const aud = new URL(endpoint).origin;
    const head = b64u(JSON.stringify({ typ: 'JWT', alg: 'ES256' }));
    const body = b64u(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: deps.contact?.() || `mailto:admin@${(cfg.publicUrl || 'https://localhost').replace(/^https?:\/\//, '').replace(/[:/].*$/, '')}` }));
    const key = crypto.createPrivateKey({ key: v.jwk, format: 'jwk' });
    const sig = crypto.sign('sha256', Buffer.from(`${head}.${body}`), { key, dsaEncoding: 'ieee-p1363' });
    return `vapid t=${head}.${body}.${b64u(sig)}, k=${v.pub}`;
  }

  const prefsOf = (uid) => {
    let v = {};
    try { v = JSON.parse(db.get('SELECT value FROM platform_settings WHERE key = ?', `push_prefs:${uid}`)?.value || '{}'); } catch { /* defaults */ }
    return { ...DEFAULT_PREFS, ...v, quiet: { ...DEFAULT_PREFS.quiet, ...(v.quiet || {}) } };
  };
  const quietNow = (q) => {
    if (!q.on) return false;
    let hm;
    try { hm = new Intl.DateTimeFormat('en-GB', { timeZone: q.tz, hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).format(new Date()); } catch { return false; }
    return q.start <= q.end ? hm >= q.start && hm < q.end : hm >= q.start || hm < q.end;
  };

  // Send to every device of these people (who want this kind, and it isn't their quiet time).
  async function notify(userIds, msg) {
    const kind = msg.kind;
    const sent = [];
    for (const uid of [...new Set(userIds.filter(Boolean))]) {
      const pr = prefsOf(uid);
      if (kind && pr[kind] === false) continue;
      if (quietNow(pr.quiet) && !(kind === 'alert' && msg.critical && pr.quiet.alertsAnyway)) continue;
      for (const s of db.all('SELECT * FROM push_subs WHERE user_id = ?', uid)) sent.push(deliver(s, msg));
    }
    return (await Promise.all(sent)).filter(Boolean).length;
  }
  async function deliver(s, msg) {
    try {
      const payload = JSON.stringify({ title: String(msg.title || 'SBS Beacon').slice(0, 120), body: String(msg.body || '').slice(0, 300), url: msg.url || '/', tag: msg.tag || undefined, kind: msg.kind || '' });
      const res = await fetchImpl(s.endpoint, { method: 'POST', headers: { authorization: vapidHeader(s.endpoint), 'content-encoding': 'aes128gcm', 'content-type': 'application/octet-stream', ttl: '86400', urgency: msg.critical ? 'high' : 'normal' },
        body: encrypt(payload, s.p256dh, s.auth), signal: AbortSignal.timeout(10_000) });
      if (res.status === 404 || res.status === 410) { db.run('DELETE FROM push_subs WHERE id = ?', s.id); return false; }
      db.run('UPDATE push_subs SET last_ok_at = ?, fails = 0 WHERE id = ?', U.now(), s.id);
      return res.ok;
    } catch (e) {
      db.run('UPDATE push_subs SET fails = fails + 1 WHERE id = ?', s.id);
      if ((db.get('SELECT fails FROM push_subs WHERE id = ?', s.id)?.fails || 0) > 20) db.run('DELETE FROM push_subs WHERE id = ?', s.id);
      return false;
    }
  }

  const staff = (req) => { const u = requireUser(req); if (!u.is_superadmin && !providerRole(u)) throw new HttpError(403, 'technicians only'); return u; };
  route('GET', '/api/push', ({ req }) => {
    const u = staff(req);
    return { publicKey: vapid().pub, prefs: prefsOf(u.id), kinds: KINDS,
      devices: db.all('SELECT id, device, created_at, last_ok_at FROM push_subs WHERE user_id = ? ORDER BY created_at DESC', u.id).map((r) => ({ id: r.id, device: r.device, createdAt: r.created_at, lastOkAt: r.last_ok_at })) };
  });
  route('POST', '/api/push/subscribe', ({ req, body }) => {
    const u = staff(req);
    const sub = body?.subscription || {};
    const endpoint = String(sub.endpoint || '');
    let url; try { url = new URL(endpoint); } catch { throw bad('not a push address'); }
    if (url.protocol !== 'https:' && !(deps.allowHttpPush && url.hostname === '127.0.0.1')) throw bad('push addresses are https');
    const p256dh = String(sub.keys?.p256dh || ''), auth = String(sub.keys?.auth || '');
    if (unb64u(p256dh).length !== 65 || unb64u(auth).length !== 16) throw bad('missing push keys');
    const device = String(body.device || '').slice(0, 80);
    const cur = db.get('SELECT id FROM push_subs WHERE endpoint = ?', endpoint);
    if (cur) db.run('UPDATE push_subs SET user_id = ?, p256dh = ?, auth = ?, device = ? WHERE id = ?', u.id, p256dh, auth, device, cur.id);
    else db.run('INSERT INTO push_subs (id, user_id, endpoint, p256dh, auth, device, created_at, fails) VALUES (?,?,?,?,?,?,?,0)', U.id('psh'), u.id, endpoint, p256dh, auth, device, U.now());
    return { ok: true };
  });
  route('POST', '/api/push/unsubscribe', ({ req, body }) => {
    const u = staff(req);
    if (body?.id) db.run('DELETE FROM push_subs WHERE id = ? AND user_id = ?', String(body.id), u.id);
    else db.run('DELETE FROM push_subs WHERE endpoint = ? AND user_id = ?', String(body?.endpoint || ''), u.id);
    return { ok: true };
  });
  route('PUT', '/api/push/prefs', ({ req, body }) => {
    const u = staff(req);
    const v = { ...prefsOf(u.id) };
    for (const k of KINDS) if (body?.[k] !== undefined) v[k] = !!body[k];
    if (body?.quiet) {
      const q = body.quiet, hm = (x, d) => (/^([01]\d|2[0-3]):[0-5]\d$/.test(String(x)) ? String(x) : d);
      let tz = String(q.tz || v.quiet.tz);
      try { new Intl.DateTimeFormat('en-US', { timeZone: tz }); } catch { tz = v.quiet.tz; }
      v.quiet = { on: !!q.on, start: hm(q.start, v.quiet.start), end: hm(q.end, v.quiet.end), tz, alertsAnyway: q.alertsAnyway === undefined ? v.quiet.alertsAnyway : !!q.alertsAnyway };
    }
    db.run('INSERT INTO platform_settings (key, value) VALUES (?,?) ON CONFLICT (key) DO UPDATE SET value = excluded.value', `push_prefs:${u.id}`, JSON.stringify(v));
    return { prefs: v };
  });
  route('POST', '/api/push/test', async ({ req }) => {
    const u = staff(req);
    const n = await notify([u.id], { title: 'SBS Beacon', body: 'Notifications work on this device. 🎉', url: '/', tag: 'test' });
    return { sent: n };
  });

  // ---------- what gets pushed ----------
  const staffIds = () => db.all("SELECT user_id FROM memberships WHERE tenant_id = ? AND role IN ('owner','admin')", deps.providerId() || '').map((r) => r.user_id);
  const link = (t) => `/#/t/${t.tenant_id}/ticket/${t.id}`;
  const ticket = (id) => db.get('SELECT t.*, n.name AS customer FROM tickets t JOIN tenants n ON n.id = t.tenant_id WHERE t.id = ?', id);
  const groupMembers = (g) => db.all('SELECT user_id FROM ticket_group_members WHERE grp = ?', g).map((r) => r.user_id);
  const grpOf = (id) => db.get('SELECT grp FROM ticket_props WHERE ticket_id = ?', id)?.grp || null;
  bus?.on('ticket:event', (e) => {
    setImmediate(async () => {
      try {
        const t = ticket(e.ticketId);
        if (!t) return;
        if (e.type === 'assigned' && e.to && e.to !== e.by) await notify([e.to], { kind: 'assigned', title: `Assigned to you: #${t.number}`, body: `${t.subject} · ${t.customer}`, url: link(t), tag: `t-${t.id}` });
        if (e.type === 'created' && t.assignee_id && t.assignee_id !== e.by) await notify([t.assignee_id], { kind: 'assigned', title: `Assigned to you: #${t.number}`, body: `${t.subject} · ${t.customer}`, url: link(t), tag: `t-${t.id}` });
        if ((e.type === 'created' || e.type === 'group') && !t.assignee_id) {
          const g = e.group || grpOf(t.id);
          if (g) await notify(groupMembers(g).filter((x) => x !== e.by), { kind: 'group', title: `New for ${g}: #${t.number}`, body: `${t.subject} · ${t.customer}`, url: link(t), tag: `t-${t.id}` });
        }
        if (e.type === 'comment' && !e.byTech && !e.internal) {
          const who = t.assignee_id ? [t.assignee_id] : grpOf(t.id) ? groupMembers(grpOf(t.id)) : [];
          const c = db.get('SELECT author_name, body FROM ticket_comments WHERE id = ?', e.commentId);
          await notify(who, { kind: 'reply', title: `${c?.author_name || t.requester_name || 'The customer'} replied: #${t.number}`, body: String(c?.body || t.subject).replace(/\s+/g, ' ').slice(0, 160), url: link(t), tag: `t-${t.id}` });
        }
        if (e.type === 'comment' && e.byTech) {
          const c = db.get('SELECT author_id, author_name, body FROM ticket_comments WHERE id = ?', e.commentId);
          const names = [...String(c?.body || '').matchAll(/@([A-Za-z][\w.'-]*(?:\s[A-Z][\w.'-]*)?)/g)].map((m) => m[1].toLowerCase());
          if (names.length) {
            const people = db.all(`SELECT u.id, LOWER(COALESCE(NULLIF(u.name, ''), u.email)) AS name, LOWER(u.email) AS email FROM users u WHERE u.id IN (${staffIds().map(() => '?').join(',') || "''"})`, ...staffIds());
            const hit = people.filter((p) => p.id !== c.author_id && names.some((n) => p.name === n || p.name.split(' ')[0] === n || p.name.startsWith(`${n} `) || p.email.split('@')[0] === n)).map((p) => p.id);
            await notify(hit, { kind: 'mention', title: `${c.author_name} mentioned you: #${t.number}`, body: String(c.body).replace(/\s+/g, ' ').slice(0, 160), url: link(t), tag: `t-${t.id}` });
          }
        }
      } catch (err) { console.error('push:', err.message); }
    });
  });
  // The bell's notifications (alerts, SLA warnings, group tickets) also go to phones: every 20 seconds, the new ones.
  let mark = db.get("SELECT value FROM platform_settings WHERE key = 'push_note_mark'")?.value;
  if (!mark) { mark = String(U.now()); db.run("INSERT INTO platform_settings (key, value) VALUES ('push_note_mark', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", mark); }
  async function sweepNotes() {
    const since = Number(db.get("SELECT value FROM platform_settings WHERE key = 'push_note_mark'")?.value || U.now());
    const rows = db.all("SELECT * FROM notifications WHERE created_at > ? AND kind != 'group' ORDER BY created_at LIMIT 200", since);
    if (!rows.length) return 0;
    db.run("UPDATE platform_settings SET value = ? WHERE key = 'push_note_mark'", String(rows[rows.length - 1].created_at));
    let n = 0;
    for (const r of rows) {
      const kind = /^sla/.test(r.kind) ? 'sla' : /alert|critical|warning|offline|backup|patch|security/.test(r.kind) ? 'alert' : null;
      if (!kind) continue;
      n += await notify([r.user_id], { kind, critical: /critical/.test(`${r.kind} ${r.title}`.toLowerCase()), title: r.title, body: r.body || '', url: r.href ? `/${String(r.href).replace(/^\//, '')}` : '/', tag: `n-${r.id}` });
    }
    return n;
  }
  const timer = setInterval(() => { sweepNotes().catch((e) => console.error('push notes:', e.message)); }, 20_000);
  timer.unref?.();

  return { notify, sweepNotes, vapid, encrypt };
}

module.exports = { install, encrypt, b64u, unb64u };
