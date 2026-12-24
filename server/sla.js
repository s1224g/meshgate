'use strict';
/**
 * SLAs and contracts (Admin → SLAs & Contracts, System Administrators).
 *
 * SLA policy: business hours (time zone, days, hours, holidays) or 24x7, and for each
 * priority a first-response and a resolution target. The resolution clock pauses while
 * a ticket is waiting on the customer (if the policy says so) and stops when resolved.
 *
 * Contract: what a customer pays for and how much labor it covers — managed services,
 * a monthly retainer, a prepaid block of hours, time & materials, or a fixed-fee project —
 * with a term (and auto-renewal) and an SLA policy. A customer's tickets use the SLA of
 * its active contract, or the default policy. Contracts also add lines to Billing.
 */

const PRIORITIES = ['urgent', 'high', 'normal', 'low'];
const TYPES = {
  managed: 'Managed services',
  retainer: 'Monthly retainer',
  block: 'Block of hours',
  hourly: 'Time & materials',
  project: 'Fixed-fee project',
};
const DAY = 86400_000;

// ---------- time zones and business hours ----------
const fmtCache = new Map();
function partsIn(ms, tz) {
  let f = fmtCache.get(tz);
  if (!f) {
    f = new Intl.DateTimeFormat('en-US', { timeZone: tz, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
    fmtCache.set(tz, f);
  }
  const p = Object.fromEntries(f.formatToParts(new Date(ms)).filter((x) => x.type !== 'literal').map((x) => [x.type, +x.value]));
  return { y: p.year, m: p.month, d: p.day, hh: p.hour === 24 ? 0 : p.hour, mm: p.minute, ss: p.second };
}
const offsetAt = (ms, tz) => { const p = partsIn(ms, tz); return Date.UTC(p.y, p.m - 1, p.d, p.hh, p.mm, p.ss) - Math.floor(ms / 1000) * 1000; };
// A wall-clock time in a time zone → UTC ms.
function zonedToUtc(y, m, d, hh, mm, tz) {
  const guess = Date.UTC(y, m - 1, d, hh, mm);
  const t1 = guess - offsetAt(guess, tz);
  return guess - offsetAt(t1, tz);
}
const validTz = (tz) => { try { new Intl.DateTimeFormat('en-US', { timeZone: tz }); return true; } catch { return false; } };
const hm = (s) => { const m = /^(\d{1,2}):(\d{2})$/.exec(String(s || '')); return m ? [+m[1], +m[2]] : null; };

// The working windows [from, to] (UTC ms) of each local day from the day of `a` onward.
function* windows(cal, a, maxDays = 800) {
  const p = partsIn(a, cal.tz);
  const [sh, sm] = hm(cal.start) || [8, 0], [eh, em] = hm(cal.end) || [17, 0];
  const holidays = new Set(cal.holidays || []);
  for (let i = 0; i < maxDays; i++) {
    const day = new Date(Date.UTC(p.y, p.m - 1, p.d + i));
    const y = day.getUTCFullYear(), m = day.getUTCMonth() + 1, d = day.getUTCDate();
    const iso = `${y}-${String(m).padStart(2, '0')}-${String(d).padStart(2, '0')}`;
    if (!(cal.days || []).includes(day.getUTCDay()) || holidays.has(iso)) continue;
    const from = zonedToUtc(y, m, d, sh, sm, cal.tz), to = eh * 60 + em <= sh * 60 + sm ? zonedToUtc(y, m, d + 1, eh, em, cal.tz) : zonedToUtc(y, m, d, eh, em, cal.tz);
    if (to > a) yield [from, to];
  }
}
// Working time (ms) between a and b.
function businessMs(cal, a, b) {
  if (b <= a) return 0;
  if (!cal || cal.mode === '24x7') return b - a;
  let total = 0;
  for (const [f, t] of windows(cal, a)) {
    if (f >= b) break;
    total += Math.max(0, Math.min(t, b) - Math.max(f, a));
  }
  return total;
}
// The moment `ms` of working time after `start`.
function addBusiness(cal, start, ms) {
  if (!cal || cal.mode === '24x7') return start + ms;
  let left = ms;
  for (const [f, t] of windows(cal, start)) {
    const from = Math.max(f, start);
    if (t - from >= left) return from + left;
    left -= t - from;
  }
  return null; // no working time configured
}

// ---------- validation ----------
function readPolicy(b, bad) {
  const name = String(b.name || '').trim().slice(0, 80);
  if (!name) throw bad('name the policy');
  const c = b.calendar || {};
  const mode = c.mode === '24x7' ? '24x7' : 'business';
  const tz = String(c.tz || 'America/New_York');
  if (!validTz(tz)) throw bad(`unknown time zone "${tz}"`);
  const days = [...new Set((Array.isArray(c.days) ? c.days : [1, 2, 3, 4, 5]).map(Number).filter((d) => d >= 0 && d <= 6))].sort();
  if (mode === 'business') {
    if (!days.length) throw bad('choose the working days');
    if (!hm(c.start) || !hm(c.end)) throw bad('working hours look like 08:00 and 17:00');
    if (c.start === c.end) throw bad('the working day starts and ends at the same time');
  }
  const holidays = [...new Set((Array.isArray(c.holidays) ? c.holidays : String(c.holidays || '').split(/[\s,]+/)).map((x) => String(x).trim()).filter(Boolean))];
  for (const h of holidays) if (!/^\d{4}-\d{2}-\d{2}$/.test(h)) throw bad(`holidays look like 2026-12-25 ("${h}")`);
  const targets = {};
  for (const p of PRIORITIES) {
    const t = (b.targets || {})[p] || {};
    const min = (v) => { if (v === null || v === undefined || v === '') return null; const n = Math.round(+v); if (!(n > 0 && n <= 60 * 24 * 365)) throw bad('targets are minutes, more than 0'); return n; };
    targets[p] = { response: min(t.response), resolution: min(t.resolution) };
  }
  const warn = Math.round(+(b.warnPct ?? 75));
  if (!(warn >= 10 && warn <= 99)) throw bad('warn between 10% and 99% of the time');
  return { name, description: String(b.description || '').slice(0, 500), calendar: { mode, tz, days, start: c.start || '08:00', end: c.end || '17:00', holidays: holidays.slice(0, 200) }, targets, pause_waiting: b.pauseWaiting === false ? 0 : 1, warn_pct: warn, is_default: b.isDefault ? 1 : 0 };
}
const money = (v, bad, what) => { if (v === null || v === undefined || v === '') return null; const n = Math.round(+v * 100) / 100; if (!(n >= 0 && n < 1e8)) throw bad(`${what} must be a positive amount`); return n; };
function readContract(b, bad, cur) {
  const g = (k, ck) => (b[k] !== undefined ? b[k] : cur ? cur[ck] : undefined);
  const name = String(g('name', 'name') || '').trim().slice(0, 120);
  if (!name) throw bad('name the contract');
  const type = String(g('type', 'type') || '');
  if (!TYPES[type]) throw bad('choose the contract type');
  const start = String(g('startDate', 'start_date') || '');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(start)) throw bad('choose the start date');
  const end = g('endDate', 'end_date') ? String(g('endDate', 'end_date')) : null;
  if (end && !/^\d{4}-\d{2}-\d{2}$/.test(end)) throw bad('the end date looks like 2027-12-31');
  if (end && end < start) throw bad('the contract ends before it starts');
  const status = ['active', 'cancelled'].includes(g('status', 'status')) ? g('status', 'status') : 'active';
  const autoRenew = !!g('autoRenew', 'auto_renew');
  if (autoRenew && !end) throw bad('auto-renewal needs an end date');
  const renew = Math.round(+(g('renewMonths', 'renew_months') ?? 12));
  if (!(renew >= 1 && renew <= 60)) throw bad('renew for 1 to 60 months');
  const hours = g('hoursIncluded', 'hours_included');
  const hoursIncluded = hours === null || hours === undefined || hours === '' ? null : Math.round(+hours * 100) / 100;
  if (hoursIncluded !== null && !(hoursIncluded >= 0 && hoursIncluded < 100000)) throw bad('included hours must be a positive number');
  if (['retainer', 'block'].includes(type) && !hoursIncluded) throw bad(type === 'block' ? 'how many hours are in the block?' : 'how many hours does the retainer include each month?');
  const notify = Math.round(+(g('notifyDays', 'notify_days') ?? 30));
  return {
    name, type, status, start_date: start, end_date: end, auto_renew: autoRenew ? 1 : 0, renew_months: renew, sla_id: g('slaId', 'sla_id') || null,
    monthly_fee: money(g('monthlyFee', 'monthly_fee'), bad, 'The monthly fee'), per_device: money(g('perDevice', 'per_device'), bad, 'The price per device'),
    per_user: money(g('perUser', 'per_user'), bad, 'The price per user'), hours_included: hoursIncluded, overage_rate: money(g('overageRate', 'overage_rate'), bad, 'The overage rate'),
    hourly_rate: money(g('hourlyRate', 'hourly_rate'), bad, 'The hourly rate'), fixed_fee: money(g('fixedFee', 'fixed_fee'), bad, 'The fixed fee'),
    notes: String(g('notes', 'notes') || '').slice(0, 4000), notify_days: notify >= 0 && notify <= 365 ? notify : 30,
  };
}

function install(deps) {
  const { route, db, requireUser, providerId, providerRole, HttpError, bad, audit, U } = deps;
  const isStaff = (u) => !!u.is_superadmin || !!providerRole(u);
  const staff = (req) => { const u = requireUser(req); if (!isStaff(u)) throw new HttpError(403, 'technicians only'); return u; };
  const sysadmin = (req) => { const u = requireUser(req); if (!u.sysadmin) throw new HttpError(403, 'only a System Administrator can change SLAs and contracts'); return u; };
  const ymd = (ms, tz = 'America/New_York') => { const p = partsIn(ms, tz); return `${p.y}-${String(p.m).padStart(2, '0')}-${String(p.d).padStart(2, '0')}`; };

  // A starter policy, the first time.
  if (!db.get('SELECT 1 FROM sla_policies LIMIT 1')) {
    const now = U.now();
    const H = 60;
    db.run('INSERT INTO sla_policies (id, name, description, is_default, calendar, targets, pause_waiting, warn_pct, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)',
      U.id('sla'), 'Standard', 'Business hours, Monday to Friday 8 AM – 5 PM Eastern.', 1,
      JSON.stringify({ mode: 'business', tz: 'America/New_York', days: [1, 2, 3, 4, 5], start: '08:00', end: '17:00', holidays: [] }),
      JSON.stringify({ urgent: { response: 1 * H, resolution: 4 * H }, high: { response: 2 * H, resolution: 8 * H }, normal: { response: 4 * H, resolution: 18 * H }, low: { response: 8 * H, resolution: 45 * H } }),
      1, 75, now, now);
  }

  const parsePolicy = (r) => r && ({ id: r.id, name: r.name, description: r.description, isDefault: !!r.is_default, calendar: JSON.parse(r.calendar), targets: JSON.parse(r.targets), pauseWaiting: !!r.pause_waiting, warnPct: r.warn_pct });
  const policies = () => db.all('SELECT * FROM sla_policies ORDER BY is_default DESC, name').map(parsePolicy);
  const policy = (id) => parsePolicy(db.get('SELECT * FROM sla_policies WHERE id = ?', id));

  // ---------- contracts: terms, renewals and hours ----------
  const addMonths = (iso, n) => { const [y, m, d] = iso.split('-').map(Number); const t = new Date(Date.UTC(y, m - 1 + n, 1)); const last = new Date(Date.UTC(t.getUTCFullYear(), t.getUTCMonth() + 1, 0)).getUTCDate(); return `${t.getUTCFullYear()}-${String(t.getUTCMonth() + 1).padStart(2, '0')}-${String(Math.min(d, last)).padStart(2, '0')}`; };
  // The term in force on `today`: renewals roll the end date forward.
  function term(c, today) {
    let start = c.start_date, end = c.end_date;
    if (end && c.auto_renew) { let guard = 0; while (end < today && guard++ < 600) { start = addDay(end); end = addMonths(end, c.renew_months); } }
    return { start, end };
  }
  const addDay = (iso) => { const [y, m, d] = iso.split('-').map(Number); const t = new Date(Date.UTC(y, m - 1, d + 1)); return t.toISOString().slice(0, 10); };
  function state(c, today) {
    if (c.status === 'cancelled') return 'cancelled';
    const t = term(c, today);
    if (c.start_date > today) return 'upcoming';
    if (t.end && t.end < today) return 'expired';
    return 'active';
  }
  const daysBetween = (a, b) => Math.round((Date.UTC(...b.split('-').map((x, i) => (i === 1 ? +x - 1 : +x))) - Date.UTC(...a.split('-').map((x, i) => (i === 1 ? +x - 1 : +x)))) / DAY);
  // Hours used: this month for managed / retainer, the term for a block or project.
  function usage(c, now = U.now()) {
    const tz = (c.sla_id && policy(c.sla_id)?.calendar.tz) || 'America/New_York';
    const today = ymd(now, tz);
    let from, to, period;
    if (['managed', 'retainer', 'hourly'].includes(c.type)) {
      const p = partsIn(now, tz);
      from = zonedToUtc(p.y, p.m, 1, 0, 0, tz); to = zonedToUtc(p.y, p.m + 1, 1, 0, 0, tz); period = 'month';
    } else {
      const t = term(c, today);
      const [y, m, d] = t.start.split('-').map(Number);
      from = zonedToUtc(y, m, d, 0, 0, tz);
      to = t.end ? zonedToUtc(...t.end.split('-').map(Number), 23, 59, tz) + 60_000 : now + DAY;
      period = 'term';
    }
    const secs = db.get('SELECT COALESCE(SUM(tt.seconds), 0) AS s FROM ticket_time tt JOIN tickets t ON t.id = tt.ticket_id WHERE t.tenant_id = ? AND tt.billable = 1 AND tt.started_at >= ? AND tt.started_at < ?', c.tenant_id, from, to).s;
    const used = Math.round((secs / 3600) * 100) / 100;
    return { period, used, included: c.hours_included, remaining: c.hours_included === null ? null : Math.round((c.hours_included - used) * 100) / 100 };
  }
  const devicesOf = (tid) => db.get('SELECT COUNT(*) AS c FROM nodes WHERE tenant_id = ? AND disabled = 0 AND id NOT IN (SELECT node_id FROM builtin_relays WHERE node_id IS NOT NULL)', tid).c;
  const usersOf = (tid) => db.get('SELECT COUNT(*) AS c FROM contacts WHERE tenant_id = ?', tid).c;
  function monthlyValue(c) {
    if (!['managed', 'retainer'].includes(c.type)) return null;
    return Math.round(((c.monthly_fee || 0) + (c.per_device || 0) * devicesOf(c.tenant_id) + (c.per_user || 0) * usersOf(c.tenant_id)) * 100) / 100;
  }
  function pub(c, prices) {
    const today = ymd(U.now());
    const t = term(c, today);
    const st = state(c, today);
    const pol = c.sla_id ? policy(c.sla_id) : null;
    const base = {
      id: c.id, tenantId: c.tenant_id, customer: c.customer, name: c.name, type: c.type, typeLabel: TYPES[c.type], status: c.status, state: st,
      startDate: c.start_date, endDate: c.end_date, termStart: t.start, termEnd: t.end, autoRenew: !!c.auto_renew, renewMonths: c.renew_months,
      daysLeft: t.end ? daysBetween(today, t.end) : null, expiringSoon: st === 'active' && t.end && !c.auto_renew && daysBetween(today, t.end) <= c.notify_days,
      slaId: c.sla_id, slaName: pol?.name || null, hoursIncluded: c.hours_included, usage: usage(c), notes: c.notes, notifyDays: c.notify_days,
    };
    if (!prices) return base;
    return { ...base, monthlyFee: c.monthly_fee, perDevice: c.per_device, perUser: c.per_user, overageRate: c.overage_rate, hourlyRate: c.hourly_rate, fixedFee: c.fixed_fee,
      monthlyValue: monthlyValue(c), devices: devicesOf(c.tenant_id), users: usersOf(c.tenant_id), createdBy: c.created_by, updatedAt: c.updated_at };
  }
  const CSQL = 'SELECT c.*, t.name AS customer FROM contracts c JOIN tenants t ON t.id = c.tenant_id';
  const activeContracts = (tid, now = U.now()) => db.all(`${CSQL} WHERE c.tenant_id = ? ORDER BY c.start_date DESC`, tid).filter((c) => state(c, ymd(now)) === 'active');

  // ---------- which policy a ticket uses ----------
  function policyFor(tid) {
    const c = activeContracts(tid).find((x) => x.sla_id);
    return (c && policy(c.sla_id)) || parsePolicy(db.get('SELECT * FROM sla_policies WHERE is_default = 1 LIMIT 1'));
  }
  const logStatus = (ticketId, status, at = U.now()) => db.run('INSERT INTO ticket_status_log (ticket_id, status, at) VALUES (?,?,?)', ticketId, status, at);
  function firstResponse(t) {
    const prov = providerId();
    return db.get(`SELECT MIN(c.created_at) AS at FROM ticket_comments c WHERE c.ticket_id = ? AND c.internal = 0 AND c.author_id IS NOT NULL AND (
      c.author_id IN (SELECT id FROM users WHERE is_superadmin = 1) OR c.author_id IN (SELECT user_id FROM memberships WHERE tenant_id = ? AND role IN ('owner','admin')))`, t.id, prov || '').at || null;
  }
  // The SLA of one ticket. `cache` (a Map) avoids reloading the policy for every ticket of a list.
  function ticketSla(t, now = U.now(), cache) {
    let pol = cache?.get(t.tenant_id);
    if (pol === undefined) { pol = policyFor(t.tenant_id) || null; cache?.set(t.tenant_id, pol); }
    if (!pol) return null;
    const tg = pol.targets[t.priority] || {};
    if (!tg.response && !tg.resolution) return { policy: pol.name, priority: t.priority };
    const cal = pol.calendar, warn = pol.warnPct / 100;
    const out = { policy: pol.name, priority: t.priority, hours: cal.mode === '24x7' ? '24x7' : 'business' };
    const done = ['resolved', 'closed'].includes(t.status);
    if (tg.response) {
      const target = tg.response * 60_000, due = addBusiness(cal, t.created_at, target), at = firstResponse(t);
      const used = businessMs(cal, t.created_at, at || now);
      out.response = { target: tg.response, due, at, state: at ? (at <= due ? 'met' : 'breached') : done ? 'met' : now > due ? 'breached' : used >= target * warn ? 'at_risk' : 'running' };
    }
    if (tg.resolution) {
      const target = tg.resolution * 60_000;
      let log = db.all('SELECT status, at FROM ticket_status_log WHERE ticket_id = ? ORDER BY at, rowid', t.id);
      if (!log.length || log[0].at > t.created_at) log = [{ status: 'open', at: t.created_at }, ...log];
      if (log.at(-1).status !== t.status) log.push({ status: t.status, at: done ? t.resolved_at || t.updated_at : t.updated_at });
      const counts = (s) => s === 'open' || s === 'in_progress' || (s === 'waiting' && !pol.pauseWaiting);
      let elapsed = 0;
      const end = done ? (t.resolved_at || t.updated_at) : now;
      for (let i = 0; i < log.length; i++) {
        const a = Math.max(log[i].at, t.created_at), b = Math.min(i + 1 < log.length ? log[i + 1].at : end, end);
        if (b > a && counts(log[i].status)) elapsed += businessMs(cal, a, b);
      }
      const remaining = target - elapsed;
      const paused = !done && !counts(t.status);
      out.resolution = {
        target: tg.resolution, elapsed: Math.round(elapsed / 60_000), remaining: Math.round(remaining / 60_000), paused,
        due: done || paused || remaining <= 0 ? null : addBusiness(cal, now, remaining), at: done ? end : null,
        state: done ? (elapsed <= target ? 'met' : 'breached') : remaining <= 0 ? 'breached' : paused ? 'paused' : elapsed >= target * warn ? 'at_risk' : 'running',
      };
    }
    // The one to show: the first response until it happens, then resolution.
    const r = out.response, s = out.resolution;
    out.state = [r?.state, s?.state].includes('breached') ? 'breached' : r && !r.at && r.state !== 'met' ? r.state : s ? s.state : r?.state;
    out.due = r && !r.at && r.state !== 'met' && r.state !== 'breached' ? r.due : s?.due ?? null;
    out.next = r && !r.at && r.state !== 'met' ? 'response' : 'resolution';
    return out;
  }

  // ---------- Billing: what contracts add to a customer's month ----------
  function billingLines(tid, month, laborLines) {
    const [y, mo] = month.split('-').map(Number);
    const first = `${month}-01`, last = new Date(Date.UTC(y, mo, 0)).toISOString().slice(0, 10);
    const out = [];
    const all = db.all(`${CSQL} WHERE c.tenant_id = ? AND c.status = 'active' ORDER BY c.start_date`, tid)
      .filter((c) => { const t = term(c, first); return c.start_date <= last && (!t.end || t.end >= first); });
    let laborHours = laborLines.reduce((t, l) => t + l.quantity, 0), laborAmount = laborLines.reduce((t, l) => t + l.amount, 0);
    const r2 = (n) => Math.round(n * 100) / 100;
    for (const c of all) {
      const tag = `contract:${c.id}`;
      if (['managed', 'retainer'].includes(c.type)) {
        if (c.monthly_fee) out.push({ item: `${tag}:fee`, label: `${c.name}: monthly fee`, unit: 'month', quantity: 1, price: c.monthly_fee, special: false, amount: c.monthly_fee });
        const dv = devicesOf(tid), us = usersOf(tid);
        if (c.per_device && dv) out.push({ item: `${tag}:devices`, label: `${c.name}: per device`, unit: 'device', quantity: dv, price: c.per_device, special: false, amount: r2(dv * c.per_device) });
        if (c.per_user && us) out.push({ item: `${tag}:users`, label: `${c.name}: per user`, unit: 'user', quantity: us, price: c.per_user, special: false, amount: r2(us * c.per_user) });
      }
      if (['block', 'project'].includes(c.type) && c.fixed_fee && c.start_date.slice(0, 7) === month) {
        out.push({ item: `${tag}:fixed`, label: `${c.name}: ${c.type === 'block' ? `block of ${c.hours_included} hours` : 'project fee'}`, unit: 'each', quantity: 1, price: c.fixed_fee, special: false, amount: c.fixed_fee });
      }
      // Labor the contract covers.
      if (!laborHours || !['managed', 'retainer', 'block', 'project'].includes(c.type)) continue;
      let allowance;
      if (c.type === 'managed' && c.hours_included === null) allowance = Infinity;
      else if (['managed', 'retainer'].includes(c.type)) allowance = c.hours_included || 0;
      else {
        // A block or project: what is left of its hours before this month.
        const t = term(c, first);
        const [sy, sm, sd] = t.start.split('-').map(Number);
        const before = db.get('SELECT COALESCE(SUM(tt.seconds), 0) AS s FROM ticket_time tt JOIN tickets k ON k.id = tt.ticket_id WHERE k.tenant_id = ? AND tt.billable = 1 AND tt.started_at >= ? AND tt.started_at < ?',
          tid, Date.UTC(sy, sm - 1, sd), Date.UTC(y, mo - 1, 1)).s / 3600;
        allowance = Math.max(0, (c.hours_included || 0) - before);
      }
      const covered = Math.min(laborHours, allowance);
      if (covered <= 0) continue;
      const label = `${c.name}: ${allowance === Infinity ? 'labor included' : `${r2(covered)} of ${r2(laborHours)} hours included`}`;
      if (c.overage_rate !== null && covered < laborHours) {
        // Hours past the allowance are billed at the contract's overage rate instead of the labor rates.
        const over = r2(laborHours - covered);
        out.push({ item: `${tag}:covered`, label, unit: 'hour', quantity: r2(covered), price: 0, special: false, amount: -r2(laborAmount) });
        out.push({ item: `${tag}:overage`, label: `${c.name}: hours over the allowance`, unit: 'hour', quantity: over, price: c.overage_rate, special: false, amount: r2(over * c.overage_rate) });
        laborHours = 0; laborAmount = 0;
      } else {
        const credit = r2(laborAmount * (covered / laborHours));
        out.push({ item: `${tag}:covered`, label, unit: 'hour', quantity: r2(covered), price: 0, special: false, amount: -credit });
        laborHours -= covered; laborAmount -= credit;
      }
    }
    return out;
  }

  // ---------- routes: policies ----------
  route('GET', '/api/sla/policies', ({ req }) => {
    staff(req);
    const used = Object.fromEntries(db.all('SELECT sla_id, COUNT(*) AS c FROM contracts WHERE sla_id IS NOT NULL GROUP BY sla_id').map((r) => [r.sla_id, r.c]));
    return { policies: policies().map((p) => ({ ...p, contracts: used[p.id] || 0 })), priorities: PRIORITIES };
  });
  const savePolicy = (id, v, isNew) => db.tx(() => {
    if (v.is_default) db.run('UPDATE sla_policies SET is_default = 0');
    const now = U.now();
    if (isNew) db.run('INSERT INTO sla_policies (id, name, description, is_default, calendar, targets, pause_waiting, warn_pct, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)', id, v.name, v.description, v.is_default, JSON.stringify(v.calendar), JSON.stringify(v.targets), v.pause_waiting, v.warn_pct, now, now);
    else db.run('UPDATE sla_policies SET name = ?, description = ?, is_default = CASE WHEN ? = 1 THEN 1 ELSE is_default END, calendar = ?, targets = ?, pause_waiting = ?, warn_pct = ?, updated_at = ? WHERE id = ?', v.name, v.description, v.is_default, JSON.stringify(v.calendar), JSON.stringify(v.targets), v.pause_waiting, v.warn_pct, now, id);
    if (!db.get('SELECT 1 FROM sla_policies WHERE is_default = 1')) db.run('UPDATE sla_policies SET is_default = 1 WHERE id = ?', id);
  });
  route('POST', '/api/sla/policies', ({ req, body }) => {
    const u = sysadmin(req);
    const v = readPolicy(body, bad), id = U.id('sla');
    savePolicy(id, v, true);
    audit(providerId() || null, u.email, 'sla.create', v.name);
    return policy(id);
  });
  route('PUT', '/api/sla/policies/:id', ({ req, p, body }) => {
    const u = sysadmin(req);
    if (!policy(p.id)) throw new HttpError(404, 'policy not found');
    const v = readPolicy(body, bad);
    savePolicy(p.id, v, false);
    audit(providerId() || null, u.email, 'sla.update', v.name);
    return policy(p.id);
  });
  route('DELETE', '/api/sla/policies/:id', ({ req, p }) => {
    const u = sysadmin(req);
    const cur = policy(p.id);
    if (!cur) throw new HttpError(404, 'policy not found');
    if (cur.isDefault) throw bad('make another policy the default before deleting this one');
    db.tx(() => { db.run('UPDATE contracts SET sla_id = NULL WHERE sla_id = ?', p.id); db.run('DELETE FROM sla_policies WHERE id = ?', p.id); });
    audit(providerId() || null, u.email, 'sla.delete', cur.name);
    return { ok: true };
  });

  // ---------- routes: contracts ----------
  route('GET', '/api/contracts', ({ req, url }) => {
    const u = staff(req);
    const tid = url.searchParams.get('tenantId');
    const rows = db.all(`${CSQL} ${tid ? 'WHERE c.tenant_id = ?' : ''} ORDER BY t.name, c.start_date DESC`, ...(tid ? [tid] : []));
    const list = rows.map((c) => pub(c, !!u.sysadmin));
    return { contracts: list, types: TYPES, canEdit: !!u.sysadmin, prices: !!u.sysadmin };
  });
  const getContract = (id) => { const c = db.get(`${CSQL} WHERE c.id = ?`, id); if (!c) throw new HttpError(404, 'contract not found'); return c; };
  const checkSla = (id) => { if (id && !policy(id)) throw bad('that SLA policy does not exist'); };
  route('POST', '/api/contracts', ({ req, body }) => {
    const u = sysadmin(req);
    const tid = String(body.tenantId || '');
    if (!db.get('SELECT 1 FROM tenants WHERE id = ?', tid) || tid === providerId()) throw bad('choose the customer');
    const v = readContract(body, bad);
    checkSla(v.sla_id);
    const id = U.id('ctr'), now = U.now();
    db.run(`INSERT INTO contracts (id, tenant_id, name, type, status, sla_id, start_date, end_date, auto_renew, renew_months, monthly_fee, per_device, per_user, hours_included, overage_rate, hourly_rate, fixed_fee, notes, notify_days, created_by, created_at, updated_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, tid, v.name, v.type, v.status, v.sla_id, v.start_date, v.end_date, v.auto_renew, v.renew_months, v.monthly_fee, v.per_device, v.per_user,
    v.hours_included, v.overage_rate, v.hourly_rate, v.fixed_fee, v.notes, v.notify_days, u.name || u.email, now, now);
    audit(tid, u.email, 'contract.create', v.name, TYPES[v.type]);
    return pub(getContract(id), true);
  });
  route('PUT', '/api/contracts/:id', ({ req, p, body }) => {
    const u = sysadmin(req);
    const cur = getContract(p.id);
    const v = readContract(body, bad, cur);
    checkSla(v.sla_id);
    db.run(`UPDATE contracts SET name = ?, type = ?, status = ?, sla_id = ?, start_date = ?, end_date = ?, auto_renew = ?, renew_months = ?, monthly_fee = ?, per_device = ?, per_user = ?, hours_included = ?,
      overage_rate = ?, hourly_rate = ?, fixed_fee = ?, notes = ?, notify_days = ?, updated_at = ? WHERE id = ?`, v.name, v.type, v.status, v.sla_id, v.start_date, v.end_date, v.auto_renew, v.renew_months,
    v.monthly_fee, v.per_device, v.per_user, v.hours_included, v.overage_rate, v.hourly_rate, v.fixed_fee, v.notes, v.notify_days, U.now(), cur.id);
    audit(cur.tenant_id, u.email, 'contract.update', v.name, v.status);
    return pub(getContract(cur.id), true);
  });
  route('DELETE', '/api/contracts/:id', ({ req, p }) => {
    const u = sysadmin(req);
    const cur = getContract(p.id);
    db.run('DELETE FROM contracts WHERE id = ?', cur.id);
    audit(cur.tenant_id, u.email, 'contract.delete', cur.name);
    return { ok: true };
  });
  // A customer's coverage, for technicians (no prices): contracts in force and the SLA its tickets use.
  route('GET', '/api/t/:tid/coverage', ({ req, p }) => {
    const u = staff(req);
    const pol = policyFor(p.tid);
    const list = db.all(`${CSQL} WHERE c.tenant_id = ? ORDER BY c.start_date DESC`, p.tid).map((c) => pub(c, !!u.sysadmin)).filter((c) => c.state !== 'cancelled');
    return { contracts: list, sla: pol ? { id: pol.id, name: pol.name, calendar: pol.calendar, targets: pol.targets, pauseWaiting: pol.pauseWaiting, isDefault: pol.isDefault } : null };
  });

  // Active contracts whose term ends within their reminder window (notify_days).
  function contractsDue() {
    return db.all(`${CSQL} WHERE c.status = 'active'`).map((c) => pub(c, false))
      .filter((c) => c.state === 'active' && c.termEnd && c.daysLeft !== null && c.daysLeft >= 0 && c.daysLeft <= c.notifyDays);
  }
  return { ticketSla, logStatus, billingLines, policyFor, businessMs, addBusiness, contractsDue };
}

module.exports = { install, businessMs, addBusiness, zonedToUtc, partsIn, PRIORITIES, TYPES };
