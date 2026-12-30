'use strict';
/*
 * Automatic tickets, assigned to the "SBS Automation" technician (it can't sign in) or to a chosen technician:
 *   automation  a scheduled automation finishes: one ticket per customer per run, solved when every device succeeded
 *   backup      a backup alert opens (a failed backup, no successful backup for too long, a failed backup check)
 *   offline     a device stops checking in (its offline alert opens)
 * Backup and offline tickets are solved by themselves when their alert clears, as long as nobody has taken them over
 * (still assigned to the automatic technician and still Open). Only things that happen after a switch is turned on
 * make tickets. A System Administrator sets this in Admin → Settings → Automatic tickets.
 */
const AUTO_USER = 'usr_automation';
const KINDS = ['automation', 'backup', 'offline'];
const DONE = ['success', 'failed', 'timeout', 'missed', 'canceled'];

function install(deps) {
  const { route, db, requireUser, providerId, HttpError, audit, U, tickets } = deps;

  // The automatic technician: a user nobody can sign in as (no password) and with no memberships.
  if (!db.get('SELECT 1 FROM users WHERE id = ?', AUTO_USER)) {
    db.run("INSERT INTO users (id, email, name, password_hash, created_at) VALUES (?, 'automation@sbs-beacon.invalid', 'SBS Automation', 'none', ?)", AUTO_USER, U.now());
  }

  const putSetting = (k, v) => db.run('INSERT INTO platform_settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value', k, v);
  function settings() {
    let s = null;
    try { s = JSON.parse(db.get("SELECT value FROM platform_settings WHERE key = 'auto_tickets'")?.value || 'null'); } catch { /* reset below */ }
    if (!s) { // first start: all on, from now
      const now = U.now();
      s = { assignee: AUTO_USER, automation: { on: true, since: now }, backup: { on: true, since: now }, offline: { on: true, since: now } };
      putSetting('auto_tickets', JSON.stringify(s));
    }
    return s;
  }
  const assignee = (s) => (s.assignee && db.get('SELECT 1 FROM users WHERE id = ?', s.assignee) ? s.assignee : AUTO_USER);
  const publicSettings = (s) => ({
    assignee: assignee(s), automation: !!s.automation?.on, backup: !!s.backup?.on, offline: !!s.offline?.on,
    technicians: [{ id: AUTO_USER, name: 'SBS Automation' }, ...tickets.technicians().filter((t) => t.id !== AUTO_USER).map((t) => ({ id: t.id, name: t.name || t.email }))],
  });

  route('GET', '/api/settings/auto-tickets', ({ req }) => {
    const u = requireUser(req);
    if (!u.sysadmin) throw new HttpError(403, 'only a System Administrator can see this');
    return publicSettings(settings());
  });
  route('PUT', '/api/settings/auto-tickets', ({ req, body }) => {
    const u = requireUser(req);
    if (!u.sysadmin) throw new HttpError(403, 'only a System Administrator can change this');
    const s = settings();
    for (const k of KINDS) {
      if (body[k] === undefined) continue;
      const on = !!body[k];
      if (on && !s[k]?.on) s[k] = { on: true, since: U.now() }; // only from now: no tickets for what happened while off
      else if (!on) s[k] = { on: false, since: s[k]?.since || 0 };
    }
    if (body.assignee !== undefined) {
      if (body.assignee !== AUTO_USER && !tickets.technicians().some((t) => t.id === body.assignee)) throw new HttpError(400, 'choose a technician');
      s.assignee = body.assignee;
    }
    putSetting('auto_tickets', JSON.stringify(s));
    audit(providerId() || '', u.email, 'settings.auto_tickets', 'Automatic tickets', publicSettings(s));
    return publicSettings(s);
  });

  const author = { id: AUTO_USER, name: 'SBS Automation', email: '' };
  const made = (key) => db.get('SELECT ticket_id FROM auto_tickets WHERE key = ?', key);
  const remember = (key, ticketId) => db.run('INSERT OR IGNORE INTO auto_tickets (key, ticket_id, created_at) VALUES (?,?,?)', key, ticketId, U.now());
  const ago = (ms) => new Date(ms).toISOString().slice(0, 16).replace('T', ' ') + ' UTC';

  function fromAlerts(s, kind, rule) {
    if (!s[kind]?.on) return 0;
    let n = 0;
    const list = db.all(`SELECT a.* FROM mon_alerts a WHERE a.rule = ? AND a.resolved_at IS NULL AND a.opened_at >= ?
      AND NOT EXISTS (SELECT 1 FROM auto_tickets x WHERE x.key = 'alert:' || a.id)
      AND NOT EXISTS (SELECT 1 FROM tickets t WHERE t.alert_id = a.id)`, rule, s[kind].since);
    for (const a of list) {
      const node = a.node_id && db.get('SELECT id FROM nodes WHERE id = ? AND tenant_id = ?', a.node_id, a.tenant_id);
      const subject = kind === 'offline' ? `Not checking in: ${a.node_name}` : `Backup problem: ${a.node_name}`;
      const t = tickets.create({
        tid: a.tenant_id, subject: subject.slice(0, 200), priority: a.severity === 'critical' ? 'high' : 'normal', nodeId: node ? a.node_id : null,
        body: `${a.message}\n\nOpened automatically at ${ago(a.opened_at)}. This ticket is solved by itself when the alert clears, unless someone takes it over.`,
        requester: { name: 'SBS Automation', email: '' }, source: 'alert', assigneeId: assignee(s), alertId: a.id, author,
      });
      remember(`alert:${a.id}`, t.id);
      n++;
    }
    return n;
  }

  // An alert cleared: solve its automatic ticket if nobody has taken it over.
  function closeCleared() {
    const rows = db.all(`SELECT t.*, a.resolved_at AS alert_resolved FROM auto_tickets x JOIN tickets t ON t.id = x.ticket_id JOIN mon_alerts a ON a.id = t.alert_id
      WHERE x.key LIKE 'alert:%' AND x.closed = 0 AND a.resolved_at IS NOT NULL`);
    for (const t of rows) {
      db.run('UPDATE auto_tickets SET closed = 1 WHERE ticket_id = ?', t.id);
      const untouched = t.status === 'open' && (t.assignee_id === AUTO_USER || t.assignee_id === settings().assignee) &&
        !db.get('SELECT 1 FROM ticket_comments WHERE ticket_id = ? AND author_id IS NOT ? ', t.id, AUTO_USER);
      tickets.addComment(t, { authorId: AUTO_USER, name: 'SBS Automation', email: '', body: `The alert cleared at ${ago(t.alert_resolved)}.${untouched ? ' Solving this ticket.' : ''}`, internal: true, via: 'web', byTech: true });
      if (untouched) db.run("UPDATE tickets SET status = 'resolved', resolved_at = ?, updated_at = ? WHERE id = ?", U.now(), U.now(), t.id);
    }
  }

  // Scheduled automations: one ticket per customer per run, once every device has finished.
  function fromAutomations(s) {
    if (!s.automation?.on) return 0;
    let n = 0;
    const groups = db.all(`SELECT r.batch_id, r.tenant_id, r.policy_id, MIN(r.created_at) AS created, COUNT(*) AS total,
        SUM(CASE WHEN r.status IN (${DONE.map(() => '?').join(',')}) THEN 1 ELSE 0 END) AS finished
      FROM script_runs r WHERE r.policy_id IS NOT NULL AND r.batch_id IS NOT NULL AND r.created_at >= ?
        AND NOT EXISTS (SELECT 1 FROM auto_tickets x WHERE x.key = 'run:' || r.batch_id || ':' || r.tenant_id)
      GROUP BY r.batch_id, r.tenant_id HAVING finished = total`, ...DONE, s.automation.since);
    for (const g of groups) {
      const runs = db.all('SELECT * FROM script_runs WHERE batch_id = ? AND tenant_id = ? ORDER BY node_name', g.batch_id, g.tenant_id);
      const key = `run:${g.batch_id}:${g.tenant_id}`;
      if (runs.every((r) => r.status === 'canceled')) { remember(key, null); continue; }
      const policy = db.get('SELECT name FROM script_policies WHERE id = ?', g.policy_id);
      const good = runs.filter((r) => r.status === 'success').length;
      const allGood = good === runs.length;
      const label = { success: 'done', failed: 'failed', timeout: 'took too long', missed: 'was offline all day', canceled: 'canceled' };
      const lines = runs.map((r) => {
        const out = String(r.output || '').trim().split('\n').slice(-5).join('\n').slice(0, 600);
        return `• ${r.node_name}: ${label[r.status] || r.status}${r.exit_code != null && r.status !== 'success' ? ` (exit code ${r.exit_code})` : ''}${r.message ? ` - ${r.message}` : ''}${out ? `\n${out}` : ''}`;
      });
      const what = policy?.name || runs[0].script_name;
      const t = tickets.create({
        tid: g.tenant_id, subject: `Automation: ${what}${allGood ? '' : ` (${runs.length - good} of ${runs.length} need attention)`}`.slice(0, 200),
        priority: allGood ? 'low' : 'normal', nodeId: runs.length === 1 ? runs[0].node_id : null,
        body: `${runs[0].script_name} ran on ${runs.length} device${runs.length === 1 ? '' : 's'} (${ago(g.created)}): ${good} done${allGood ? '.' : `, ${runs.length - good} not.`}\n\n${lines.join('\n\n')}`,
        requester: { name: 'SBS Automation', email: '' }, source: 'alert', assigneeId: assignee(s), author,
      });
      if (allGood) db.run("UPDATE tickets SET status = 'resolved', resolved_at = ?, updated_at = ? WHERE id = ?", U.now(), U.now(), t.id);
      remember(key, t.id);
      n++;
    }
    return n;
  }

  function tick() {
    const s = settings();
    const n = fromAlerts(s, 'backup', 'backup') + fromAlerts(s, 'offline', 'offline') + fromAutomations(s);
    closeCleared();
    return n;
  }
  const timer = setInterval(() => { try { tick(); } catch (e) { console.error('auto tickets:', e.message); } }, 60_000);
  timer.unref?.();

  return { tick, AUTO_USER };
}

module.exports = { install, AUTO_USER };
