'use strict';
/*
 * Admin → Alert settings: for each kind of alert, who hears about a new one.
 *   Bell    every SBS technician's bell: off, critical only, or every alert of that kind.
 *   Email   to a list of addresses (when ticket email is on): off, critical only, or every alert.
 * Whether an alert makes a ticket stays under Automatic tickets (offline and backup), shown on the same page.
 *
 * Admin → Configuration policies: per customer, what applies to it: thresholds (the defaults or its own),
 * remote access (ask first or unattended), which patch profile covers its Windows computers, and how many
 * automations reach it.
 */
const KINDS = {
  offline: 'Device offline', cpu: 'High CPU', memory: 'High memory', disk: 'Disk space', temperature: 'High temperature',
  service: 'Service stopped', protect: 'Antivirus problem', threat: 'Threat found', backup: 'Backup', network: 'Network scan (new devices)',
};
const LEVELS = ['off', 'critical', 'all'];
const DEFAULT = { bell: 'critical', email: 'off', to: [] };

function install(deps) {
  const { route, db, requireUser, providerId, providerRole, isSysAdmin, HttpError, bad, audit, U, mailer, tickets, monitor, screen, patches, automation } = deps;
  const requireStaff = (req) => { const u = requireUser(req); if (!u.is_superadmin && !providerRole(u)) throw new HttpError(403, 'technicians only'); return u; };
  const requireSys = (req) => { const u = requireUser(req); if (!isSysAdmin(u)) throw new HttpError(403, 'only a System Administrator can change this'); return u; };
  const get = (k) => db.get('SELECT value FROM platform_settings WHERE key = ?', k)?.value;
  const put = (k, v) => db.run('INSERT INTO platform_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value', k, v);

  function settings() {
    let s = {};
    try { s = JSON.parse(get('alert_settings') || '{}') || {}; } catch { /* defaults */ }
    return Object.fromEntries(Object.keys(KINDS).map((k) => [k, { ...DEFAULT, ...(s[k] || {}) }]));
  }
  route('GET', '/api/alert-settings', ({ req }) => {
    const u = requireStaff(req);
    return { settings: settings(), kinds: KINDS, canEdit: isSysAdmin(u), emailOn: !!mailer?.configured() };
  });
  route('PUT', '/api/alert-settings', ({ req, body }) => {
    const u = requireSys(req);
    const cur = settings();
    for (const [k, v] of Object.entries(body?.settings || {})) {
      if (!KINDS[k]) throw bad(`unknown alert kind "${k}"`);
      const bell = v.bell === undefined ? cur[k].bell : String(v.bell);
      const email = v.email === undefined ? cur[k].email : String(v.email);
      if (!LEVELS.includes(bell) || !LEVELS.includes(email)) throw bad('choose off, critical or all');
      const to = v.to === undefined ? cur[k].to : String(Array.isArray(v.to) ? v.to.join(',') : v.to).split(/[\s,;]+/).filter(Boolean).slice(0, 10);
      for (const e of to) if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e)) throw bad(`"${e}" is not an email address`);
      if (email !== 'off' && !to.length) throw bad(`${KINDS[k]}: add an email address, or set email to off`);
      cur[k] = { bell, email, to: to.map((e) => e.toLowerCase()) };
    }
    put('alert_settings', JSON.stringify(cur));
    audit(providerId() || '', u.email, 'alert.settings', '', cur);
    return { settings: cur };
  });

  // ---------- telling people about new alerts ----------
  const RULE_LABEL = { ...KINDS };
  async function notifyNew(now = U.now()) {
    let mark = Number(get('alert_notify_mark')) || 0;
    if (!mark) { put('alert_notify_mark', String(now)); return 0; } // first start: only alerts from now on
    const rows = db.all('SELECT a.*, t.name AS customer, n.os FROM mon_alerts a JOIN tenants t ON t.id = a.tenant_id LEFT JOIN nodes n ON n.id = a.node_id WHERE a.opened_at > ? AND a.opened_at <= ? ORDER BY a.opened_at', mark, now);
    if (!rows.length) return 0;
    put('alert_notify_mark', String(rows[rows.length - 1].opened_at));
    const s = settings();
    const techs = () => tickets.technicians().filter((x) => x.id !== 'usr_automation');
    let n = 0;
    for (const a of rows) {
      if (a.resolved_at) continue;
      const k = KINDS[a.rule] ? a.rule : null;
      const cfg = k ? s[k] : DEFAULT;
      const want = (lvl) => lvl === 'all' || (lvl === 'critical' && a.severity === 'critical');
      const title = `${a.severity === 'critical' ? 'Critical' : 'Warning'}: ${a.node_name}: ${a.message}`.slice(0, 200);
      const href = `#/t/${a.tenant_id}/monitoring`;
      if (want(cfg.bell)) {
        for (const p of techs()) db.run('INSERT INTO notifications (id, user_id, kind, title, body, href, created_at) VALUES (?,?,?,?,?,?,?)', U.id('ntf'), p.id, 'alert', title, `${a.customer} · ${RULE_LABEL[a.rule] || a.rule}`, href, U.now());
        n++;
      }
      if (want(cfg.email) && cfg.to.length && mailer?.configured()) {
        const fmt = (ms) => new Date(ms).toLocaleString('en-US', { timeZone: 'America/New_York', dateStyle: 'medium', timeStyle: 'short' }) + ' ET';
        const m = mailer.alertEmail({ intro: 'A new alert opened in SBS Beacon.', severity: a.severity, headline: a.message,
          rows: [['Device', `${a.node_name}${a.os ? ` (${a.os})` : ''}`], ['Customer', a.customer], ['Type', RULE_LABEL[a.rule] || a.rule], ['Opened', fmt(a.opened_at)]] });
        for (const to of cfg.to) await mailer.send({ to, subject: `[${a.severity === 'critical' ? 'Critical' : 'Warning'}] ${a.customer}: ${a.node_name}: ${a.message}`.slice(0, 200), text: m.text, html: m.html, attachments: m.attachments }).catch(() => false);
      }
    }
    return n;
  }
  const timer = setInterval(() => { notifyNew().catch((e) => console.error('alert notices:', e.message)); }, 30_000);
  timer.unref?.();

  // ---------- Configuration policies ----------
  route('GET', '/api/config-policies', ({ req }) => {
    requireStaff(req);
    const prov = providerId() || '';
    const tenants = db.all('SELECT id, name FROM tenants ORDER BY id = ? DESC, name COLLATE NOCASE', prov);
    const nodes = db.all('SELECT * FROM nodes WHERE managed = 1 AND disabled = 0 AND id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL)');
    const unmanaged = new Set(db.all('SELECT node_id FROM node_unmanaged').map((r) => r.node_id));
    // Automations: how many of each customer's devices each one reaches.
    const pols = db.all("SELECT id, name, targets, enabled FROM script_policies WHERE enabled = 1").map((p) => {
      let ids = new Set();
      try { ids = new Set(automation.resolve(automation.readTargets(JSON.parse(p.targets))).map((d) => d.id)); } catch { /* bad targets */ }
      return { name: p.name, ids };
    });
    return {
      defaults: monitor.defaults(), remoteDefault: screen.remoteDefaults().mode,
      customers: tenants.map((t) => {
        const mine = nodes.filter((n) => n.tenant_id === t.id);
        const win = mine.filter((n) => /windows/i.test(n.os || '') && !unmanaged.has(n.id));
        const profiles = new Map(); let uncovered = 0;
        for (const n of win) { const pf = patches.profileFor(n); if (pf) profiles.set(pf.name, (profiles.get(pf.name) || 0) + 1); else uncovered++; }
        return {
          id: t.id, name: t.name, provider: t.id === prov, devices: mine.length, windows: win.length, unmanaged: mine.filter((n) => unmanaged.has(n.id)).length,
          thresholds: monitor.isCustom(t.id) ? 'custom' : 'default',
          remote: { mode: screen.modeOf(t.id), own: screen.tenantMode(t.id) },
          patch: { profiles: [...profiles].map(([name, count]) => ({ name, count })), uncovered },
          automations: pols.filter((p) => mine.some((n) => p.ids.has(n.id))).map((p) => p.name),
        };
      }),
    };
  });

  return { settings, notifyNew };
}

module.exports = { install, KINDS };
