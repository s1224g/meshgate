'use strict';
/**
 * Notifications: the bell in the top bar, plus email when ticket email is set up.
 *
 * A background check (every 5 minutes) sends:
 *  - SLA warnings: a ticket's response or resolution target is at risk or breached.
 *    To the assigned technician, or to every technician when nobody is assigned.
 *  - Contract reminders: an active contract ends (or renews) within its reminder
 *    window ("Remind me N days before"). To the System Administrators.
 * Each warning is sent once (notices_sent remembers it).
 */
const DEFAULTS = { slaRisk: true, slaBreach: true, contracts: true, email: true, extra: [] };
const KEY = 'notices_settings';
const EMAIL = /^[^\s@<>(),;:"]+@[^\s@<>(),;:"]+\.[^\s@<>(),;:"]+$/;
const KEEP_MS = 90 * 86400_000;

function install(deps) {
  const { route, db, cfg, requireUser, providerId, HttpError, bad, audit, U, sla, mailer } = deps;

  const settings = () => {
    try { return { ...DEFAULTS, ...JSON.parse(db.get('SELECT value FROM platform_settings WHERE key = ?', KEY)?.value || '{}') }; } catch { return { ...DEFAULTS }; }
  };
  const saveSettings = (s) => db.run('INSERT INTO platform_settings (key, value) VALUES (?,?) ON CONFLICT (key) DO UPDATE SET value = excluded.value', KEY, JSON.stringify(s));

  // Who gets what.
  const staff = () => {
    const prov = providerId();
    return db.all(`SELECT id, email, name FROM users WHERE is_superadmin = 1 OR id IN (SELECT user_id FROM memberships WHERE tenant_id = ? AND role IN ('owner','admin')) ORDER BY email`, prov || '');
  };
  const sysadmins = () => {
    const prov = providerId();
    return db.all(`SELECT id, email, name FROM users WHERE is_superadmin = 1 OR id IN (SELECT user_id FROM memberships WHERE tenant_id = ? AND role = 'owner') ORDER BY email`, prov || '');
  };

  const sent = (key) => !!db.get('SELECT 1 FROM notices_sent WHERE key = ?', key);
  const mark = (key) => db.run('INSERT OR IGNORE INTO notices_sent (key, at) VALUES (?,?)', key, U.now());

  // One notice to a list of people: the bell for each, plus email (to them and the extra addresses).
  async function notify(users, n, s = settings()) {
    const now = U.now();
    for (const u of users) {
      db.run('INSERT INTO notifications (id, user_id, kind, title, body, href, created_at) VALUES (?,?,?,?,?,?,?)', U.id('ntf'), u.id, n.kind, n.title.slice(0, 200), (n.body || '').slice(0, 1000), n.href || '', now);
    }
    if (!s.email || !mailer?.configured()) return;
    const link = n.href && cfg.publicUrl ? `\n\nOpen it: ${cfg.publicUrl}/${n.href}` : '';
    const to = [...new Set([...users.map((u) => u.email), ...s.extra].map((e) => String(e).toLowerCase()))];
    for (const addr of to) await mailer.send({ to: addr, subject: n.title.slice(0, 200), text: `${n.body || n.title}${link}` }).catch(() => false);
  }

  const MIN = (m) => (m >= 1440 && m % 1440 === 0 ? `${m / 1440}d` : m >= 60 ? `${Math.round((m / 60) * 10) / 10}h` : `${m}m`);
  const when = (ms) => new Date(ms).toLocaleString('en-US', { timeZone: 'America/New_York', dateStyle: 'medium', timeStyle: 'short' }) + ' ET';

  async function check() {
    const s = settings();
    const out = { sla: 0, contracts: 0 };
    const prov = providerId();
    if (!prov) return out;
    // ---- SLA warnings
    if (s.slaRisk || s.slaBreach) {
      const cache = new Map();
      const open = db.all(`SELECT t.*, n.name AS customer FROM tickets t JOIN tenants n ON n.id = t.tenant_id WHERE t.status IN ('open','in_progress','waiting')`);
      let team;
      for (const t of open) {
        const st = sla.ticketSla(t, U.now(), cache);
        if (!st) continue;
        for (const kind of ['response', 'resolution']) {
          const x = st[kind];
          if (!x || !['at_risk', 'breached'].includes(x.state)) continue;
          if (x.state === 'at_risk' ? !s.slaRisk : !s.slaBreach) continue;
          const key = `sla:${t.id}:${kind}:${x.state}`;
          if (sent(key)) continue;
          // An at-risk warning is pointless once it has already breached.
          if (x.state === 'at_risk' && sent(`sla:${t.id}:${kind}:breached`)) continue;
          mark(key);
          const who = t.assignee_id ? db.all('SELECT id, email, name FROM users WHERE id = ?', t.assignee_id) : (team ||= staff());
          const what = kind === 'response' ? 'first response' : 'resolution';
          const title = x.state === 'breached'
            ? `SLA breached: #${t.number} ${t.subject}`
            : `SLA at risk: #${t.number} ${t.subject}`;
          const body = `${t.customer} · ${t.priority} priority · ${st.policy}\n`
            + (x.state === 'breached'
              ? `The ${what} target (${MIN(x.target)}) has passed.`
              : `The ${what} target (${MIN(x.target)}) is close${x.due ? `: due ${when(x.due)}` : ''}.`)
            + `\n${t.assignee_id ? 'Assigned to you.' : 'Nobody is assigned.'}`;
          await notify(who, { kind: x.state === 'breached' ? 'sla_breach' : 'sla_risk', title, body, href: `#/t/${t.tenant_id}/ticket/${t.id}` }, s);
          out.sla++;
        }
      }
    }
    // ---- Contract reminders
    if (s.contracts) {
      let admins;
      for (const c of sla.contractsDue()) {
        const key = `contract:${c.id}:${c.termEnd}`;
        if (sent(key)) continue;
        mark(key);
        const days = c.daysLeft === 0 ? 'today' : c.daysLeft === 1 ? 'tomorrow' : `in ${c.daysLeft} days`;
        const title = c.autoRenew ? `Contract renews ${days}: ${c.customer} · ${c.name}` : `Contract ends ${days}: ${c.customer} · ${c.name}`;
        const body = `${c.customer}: "${c.name}" (${c.typeLabel}) ${c.autoRenew ? `renews automatically on ${c.termEnd} for ${c.renewMonths} months` : `ends on ${c.termEnd} and does not renew automatically`}.\n`
          + (c.autoRenew ? 'Review the price and terms before it renews.' : 'Renew it, or let the customer know.');
        await notify(admins ||= sysadmins(), { kind: 'contract', title, body, href: `#/t/${prov}/contracts` }, s);
        out.contracts++;
      }
    }
    db.run('DELETE FROM notifications WHERE created_at < ?', U.now() - KEEP_MS);
    return out;
  }
  let running = false;
  const tick = async () => { if (running) return; running = true; try { await check(); } catch (e) { console.error('notices:', e.message); } finally { running = false; } };
  const timer = setInterval(tick, 5 * 60_000); timer.unref?.();
  setTimeout(tick, 20_000).unref?.();

  // ---------- the bell ----------
  const isStaff = (u) => !!u.is_superadmin || staff().some((x) => x.id === u.id);
  route('GET', '/api/notifications', ({ req }) => {
    const u = requireUser(req);
    const list = db.all('SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 50', u.id);
    return {
      unread: db.get('SELECT COUNT(*) AS c FROM notifications WHERE user_id = ? AND read_at IS NULL', u.id).c,
      notifications: list.map((n) => ({ id: n.id, kind: n.kind, title: n.title, body: n.body, href: n.href, createdAt: n.created_at, read: !!n.read_at })),
    };
  });
  route('POST', '/api/notifications/read', ({ req, body }) => {
    const u = requireUser(req);
    if (body.all) db.run('UPDATE notifications SET read_at = ? WHERE user_id = ? AND read_at IS NULL', U.now(), u.id);
    else for (const id of (Array.isArray(body.ids) ? body.ids : []).slice(0, 100)) db.run('UPDATE notifications SET read_at = ? WHERE id = ? AND user_id = ? AND read_at IS NULL', U.now(), String(id), u.id);
    return { ok: true };
  });

  // ---------- settings (System Administrators) ----------
  const requireSys = (req) => {
    const u = requireUser(req);
    if (!u.sysadmin) throw new HttpError(403, 'only a System Administrator can change notifications');
    return u;
  };
  route('GET', '/api/notices/settings', ({ req }) => {
    const u = requireUser(req);
    if (!isStaff(u)) throw new HttpError(403, 'forbidden');
    return { ...settings(), emailReady: !!mailer?.configured(), canEdit: !!u.sysadmin, staff: staff().length, sysadmins: sysadmins().length };
  });
  route('PUT', '/api/notices/settings', ({ req, body }) => {
    const u = requireSys(req);
    const extra = [...new Set((Array.isArray(body.extra) ? body.extra : String(body.extra || '').split(/[,;\s]+/)).map((x) => String(x).trim().toLowerCase()).filter(Boolean))];
    if (extra.length > 10) throw bad('up to 10 extra addresses');
    const badOne = extra.find((x) => !EMAIL.test(x) || x.length > 200);
    if (badOne) throw bad(`"${badOne}" is not an email address`);
    const s = { slaRisk: body.slaRisk !== false, slaBreach: body.slaBreach !== false, contracts: body.contracts !== false, email: body.email !== false, extra };
    saveSettings(s);
    audit(providerId(), u.email, 'notices.settings', '', `SLA at risk ${s.slaRisk ? 'on' : 'off'}, breached ${s.slaBreach ? 'on' : 'off'}, contracts ${s.contracts ? 'on' : 'off'}, email ${s.email ? 'on' : 'off'}${extra.length ? `, also ${extra.join(', ')}` : ''}`);
    return { ...s, emailReady: !!mailer?.configured(), canEdit: true };
  });
  route('POST', '/api/notices/check', async ({ req }) => { requireSys(req); return check(); });

  return { check, notify };
}

module.exports = { install };
