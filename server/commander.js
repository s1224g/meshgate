'use strict';
/**
 * Ask the Commander: an AI assistant inside Command Center (Anthropic's Claude).
 *
 * - How-to questions are answered from the built-in Help articles.
 * - Lookups go through this server's own API *with the asker's session*, so the
 *   assistant sees exactly what that person may see (and only by GET).
 * - Changes are never made by the assistant: it proposes an action, the person
 *   clicks Confirm, and their browser makes the call like any other click.
 *
 * Settings (System Administrators): Admin → Settings → Ask the Commander.
 */
const help = require('./help');
const { loadKey, box } = require('./lib/secrets');

const DEFAULT_MODEL = 'claude-sonnet-5-5';
const MAX_ROUNDS = 8;
const MAX_RESULT = 14_000;
const PER_HOUR = 60;

// GET endpoints the assistant may read (with the asker's session), and what they return.
const CATALOG = `
/api/me                                   who I am, my organizations
/api/provider/customers                   (staff) every customer with device, alert and ticket counts
/api/provider/devices                     (staff) every device: customer, online, OS, IP, agent, last user, alerts, patches, rebootPending, services
/api/provider/alerts                      (staff) every open alert
/api/provider/patches                     (staff) patch status of every Windows device
/api/provider/backup                      (staff) backup status of every customer
/api/t/{tid}                              one organization (role, stats)
/api/t/{tid}/nodes                        an organization's devices
/api/t/{tid}/nodes/{nodeId}/overview      one device: machine name, domain, IPs, last login, last reboot, agent, patches, alerts, activity
/api/t/{tid}/tickets?status=active|all    tickets (for the provider org: every customer's tickets, staff)
/api/tickets/{ticketId}                   one ticket with its comments and time
/api/tickets/statuses                     ticket statuses
/api/t/{tid}/alerts                       an organization's alerts
/api/t/{tid}/monitoring                   an organization's device health
/api/t/{tid}/contacts                     an organization's contacts
/api/t/{tid}/coverage                     (staff) an organization's contracts and SLA
/api/t/{tid}/patches                      an organization's patch status
/api/t/{tid}/backup                       an organization's backup plans and status
/api/t/{tid}/network                      an organization's network devices
/api/contracts                            (staff) every contract (prices for System Administrators)
/api/sla/policies                         (staff) SLA policies
/api/billing?month=YYYY-MM                (System Administrators) the monthly bill per customer
/api/automation                           (staff) script library and devices
/api/automation/runs?nodeId=&batchId=     (staff) script runs
/api/software                             (staff) software repository
/api/kb                                   knowledge base articles
/api/docs?tenantId=                       (staff) IT documentation
/api/docs/expirations                     (staff) documentation dates expiring
/api/assets                               (staff) assets
/api/reports/summary                      (staff) customer summary report
/api/t/{tid}/audit                        an organization's audit log (admins)
/api/devices/{nodeId}/live/software       (staff) last software inventory of a device
/api/devices/{nodeId}/live/services       (staff) last services list of a device`.trim();
const NEVER = /\/(vault|agent|platform)\b|\/(file|files|dl|download|logo|export|transfers?|reveal|secret)\b|export\.csv/i;

// Actions the assistant may propose: what the browser will call once the person confirms.
const ACTIONS = {
  create_ticket: (a, ctx) => ({ method: 'POST', path: `/api/t/${ctx.staff ? ctx.prov : a.tenantId}/tickets`, body: { tenantId: a.tenantId, subject: a.subject, body: a.body || '', priority: a.priority || 'normal', ...(a.nodeId ? { nodeId: a.nodeId } : {}), ...(a.requesterEmail ? { requesterEmail: a.requesterEmail } : {}) } }),
  update_ticket: (a) => ({ method: 'PATCH', path: `/api/tickets/${a.ticketId}`, body: Object.fromEntries(Object.entries({ status: a.status, priority: a.priority, assigneeId: a.assigneeId }).filter(([, v]) => v !== undefined)) }),
  comment_ticket: (a) => ({ method: 'POST', path: `/api/tickets/${a.ticketId}/comments`, body: { body: a.body, internal: !!a.internal } }),
  acknowledge_alert: (a) => ({ method: 'POST', path: `/api/t/${a.tenantId}/alerts/${a.alertId}/ack`, body: {} }),
  resolve_alert: (a) => ({ method: 'POST', path: `/api/t/${a.tenantId}/alerts/${a.alertId}/resolve`, body: {} }),
  device_power: (a) => ({ method: 'POST', path: '/api/automation/power', body: { action: a.action, nodeIds: [a.nodeId], delay: a.delay || 0 } }),
  run_script: (a) => ({ method: 'POST', path: '/api/automation/run', body: { scriptId: a.scriptId, targets: { nodeIds: a.nodeIds || [] }, ...(a.args ? { args: a.args } : {}) } }),
};
const SAFE_ID = /^[\w-]{1,80}$/;

const TOOLS = [
  { name: 'search_help', description: 'Search the Command Center help articles (how to do things in the app). Use for any how-to or "where is" question.', input_schema: { type: 'object', properties: { query: { type: 'string' } }, required: ['query'] } },
  { name: 'find', description: 'Find customers, devices and tickets by name, IP, user, ticket number or words. Returns ids to use with api_get or actions.', input_schema: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'] } },
  { name: 'api_get', description: `Read data from Command Center (as the current user). Paths:\n${CATALOG}`, input_schema: { type: 'object', properties: { path: { type: 'string', description: 'e.g. /api/provider/devices or /api/t/org_x/tickets?status=all' } }, required: ['path'] } },
  { name: 'propose_action', description: 'Propose a change for the user to confirm (nothing happens until they click Confirm). kinds: create_ticket {tenantId, subject, body?, priority? (low|normal|high|urgent), nodeId?, requesterEmail?}; update_ticket {ticketId, status?, priority?, assigneeId?}; comment_ticket {ticketId, body, internal?}; acknowledge_alert {tenantId, alertId}; resolve_alert {tenantId, alertId}; device_power {nodeId, action: restart|shutdown|cancel, delay? seconds}; run_script {scriptId, nodeIds[], args?}.',
    input_schema: { type: 'object', properties: { kind: { type: 'string', enum: Object.keys(ACTIONS) }, label: { type: 'string', description: 'Short button text, e.g. "Restart dana-thinkpad"' }, summary: { type: 'string', description: 'One sentence describing exactly what will happen' }, args: { type: 'object' } }, required: ['kind', 'label', 'summary', 'args'] } },
];

function install(deps) {
  const { route, db, cfg, requireUser, providerId, providerRole, HttpError, bad, audit, U, server } = deps;
  const secrets = box(loadKey(cfg.dbPath));
  const api = cfg.anthropicApi || 'https://api.anthropic.com';
  const getS = () => { try { return JSON.parse(db.get("SELECT value FROM platform_settings WHERE key = 'commander'")?.value || '{}'); } catch { return {}; } };
  const putS = (v) => db.run("INSERT INTO platform_settings (key, value) VALUES ('commander', ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", JSON.stringify(v));
  const key = () => { const s = getS(); return s.key_enc ? secrets.open(s.key_enc) : ''; };
  const enabled = () => { const s = getS(); return !!(s.enabled && s.key_enc); };
  const sysadmin = (req) => { const u = requireUser(req); if (!u.sysadmin) throw new HttpError(403, 'only a System Administrator can change this'); return u; };

  // ---------- settings ----------
  route('GET', '/api/platform/commander', ({ req }) => {
    sysadmin(req);
    const s = getS();
    return { enabled: !!s.enabled, keySet: !!s.key_enc, hint: s.hint || '', model: s.model || DEFAULT_MODEL, lastError: s.lastError || null };
  });
  route('PUT', '/api/platform/commander', ({ req, body }) => {
    const u = sysadmin(req);
    const s = getS();
    if (body.apiKey !== undefined) {
      const k = String(body.apiKey || '').trim();
      if (k && !/^sk-[\w-]{20,}$/.test(k)) throw bad('that does not look like an Anthropic API key (it starts with sk-)');
      if (k) { s.key_enc = secrets.seal(k); s.hint = `…${k.slice(-4)}`; } else { delete s.key_enc; delete s.hint; }
    }
    if (body.model !== undefined) { const m = String(body.model || '').trim(); if (m && !/^[\w.-]{3,80}$/.test(m)) throw bad('unknown model name'); s.model = m || DEFAULT_MODEL; }
    if (body.enabled !== undefined) s.enabled = !!body.enabled;
    if (s.enabled && !s.key_enc) throw bad('add the API key first');
    putS(s);
    audit(providerId() || null, u.email, 'commander.settings', s.enabled ? 'on' : 'off', { model: s.model || DEFAULT_MODEL });
    return { enabled: !!s.enabled, keySet: !!s.key_enc, hint: s.hint || '', model: s.model || DEFAULT_MODEL };
  });
  route('GET', '/api/commander/status', ({ req }) => { requireUser(req); return { enabled: enabled() }; });

  // ---------- the model ----------
  async function claude(body) {
    const res = await fetch(`${api}/v1/messages`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': key(), 'anthropic-version': '2023-06-01' }, body: JSON.stringify(body), signal: AbortSignal.timeout(90_000) });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const msg = data?.error?.message || `HTTP ${res.status}`;
      const s = getS(); s.lastError = `${new Date().toISOString()} ${msg}`; putS(s);
      throw new HttpError(502, res.status === 401 ? 'the AI key was refused: a System Administrator should check it in Settings' : res.status === 429 ? 'the AI service is busy; try again in a minute' : `the AI service said: ${msg}`);
    }
    return data;
  }
  route('POST', '/api/platform/commander/test', async ({ req }) => {
    sysadmin(req);
    if (!key()) throw bad('add the API key first');
    const r = await claude({ model: getS().model || DEFAULT_MODEL, max_tokens: 20, messages: [{ role: 'user', content: 'Reply with the word OK.' }] });
    const s = getS(); s.lastError = null; putS(s);
    return { ok: true, reply: (r.content || []).map((c) => c.text || '').join('').slice(0, 100) };
  });

  // ---------- tools, run as the asker ----------
  const self = () => `http://127.0.0.1:${server.address().port}`;
  async function get(req, path) {
    const res = await fetch(self() + path, { headers: { cookie: req.headers.cookie || '', 'x-meshgate': '1', accept: 'application/json' } });
    const text = await res.text();
    if (!res.ok) { let e = text; try { e = JSON.parse(text).error || text; } catch { /* text */ } return { error: `${res.status}: ${String(e).slice(0, 300)}` }; }
    try { return JSON.parse(text); } catch { return { error: 'not JSON' }; }
  }
  const clip = (v) => { const s = JSON.stringify(v); return s.length > MAX_RESULT ? `${s.slice(0, MAX_RESULT)}… (cut: ask for something narrower)` : s; };
  async function runTool(name, input, req, ctx, actions) {
    if (name === 'search_help') {
      const found = help.search(help.visible({ staff: ctx.staff, sysadmin: ctx.sysadmin }), input.query, 3);
      return found.length ? found.map((a) => `## ${a.title} (help article "${a.id}")\n${a.body}`).join('\n\n') : 'No help article matches.';
    }
    if (name === 'api_get') {
      const p = String(input.path || '');
      if (!p.startsWith('/api/') || NEVER.test(p) || p.length > 300) return 'That path is not available to the assistant.';
      return clip(await get(req, p));
    }
    if (name === 'find') {
      const q = String(input.text || '').toLowerCase().trim();
      if (!q) return 'Say what to find.';
      const words = q.split(/\s+/);
      const hit = (s) => words.every((w) => String(s).toLowerCase().includes(w));
      const out = {};
      if (ctx.staff) {
        const [c, d, k] = await Promise.all([get(req, '/api/provider/customers'), get(req, '/api/provider/devices'), get(req, `/api/t/${ctx.prov}/tickets?status=all`)]);
        out.customers = (c.customers || []).filter((x) => hit(x.name)).slice(0, 10).map((x) => ({ id: x.id, name: x.name, devices: x.machines, online: x.online, alerts: x.alerts }));
        out.devices = (d.devices || []).filter((x) => hit([x.name, x.hostname, x.ip, x.customer, x.lastUser?.user, x.os].join(' '))).slice(0, 15)
          .map((x) => ({ id: x.id, tenantId: x.tenantId, name: x.name, customer: x.customer, online: x.online, os: x.os, ip: x.ip, lastUser: x.lastUser?.user, alerts: x.alerts, rebootPending: x.rebootPending }));
        out.tickets = (k.tickets || []).filter((x) => hit(`${x.number} #${x.number} ${x.subject} ${x.customer} ${x.requester?.name || ''} ${x.requester?.email || ''}`)).slice(0, 15)
          .map((x) => ({ id: x.id, number: x.number, subject: x.subject, customer: x.customer, tenantId: x.tenantId, status: x.status, priority: x.priority, assignee: x.assignee }));
      } else {
        const tid = ctx.tenantId;
        const [n, k] = await Promise.all([get(req, `/api/t/${tid}/nodes`), get(req, `/api/t/${tid}/tickets?status=all`)]);
        out.devices = (Array.isArray(n) ? n : []).filter((x) => hit([x.name, x.hostname, x.ip, x.os].join(' '))).slice(0, 15).map((x) => ({ id: x.id, name: x.name, online: x.online, os: x.os }));
        out.tickets = (k.tickets || []).filter((x) => hit(`${x.number} ${x.subject}`)).slice(0, 15).map((x) => ({ id: x.id, number: x.number, subject: x.subject, status: x.status }));
      }
      return clip(out);
    }
    if (name === 'propose_action') {
      const make = ACTIONS[input.kind];
      if (!make) return 'Unknown action.';
      const a = input.args || {};
      for (const k of ['ticketId', 'tenantId', 'alertId', 'nodeId', 'scriptId', 'assigneeId']) if (a[k] !== undefined && a[k] !== null && !SAFE_ID.test(String(a[k]))) return `Bad ${k}.`;
      if (input.kind === 'device_power' && !['restart', 'shutdown', 'cancel'].includes(a.action)) return 'The power action is restart, shutdown or cancel.';
      if (actions.length >= 5) return 'Too many actions in one answer.';
      const call = make(a, ctx);
      actions.push({ id: `act_${actions.length + 1}`, kind: input.kind, label: String(input.label || input.kind).slice(0, 60), summary: String(input.summary || '').slice(0, 300), ...call });
      return 'Proposed. The user sees a Confirm button; nothing has happened yet. Tell them what it will do.';
    }
    return 'Unknown tool.';
  }

  // ---------- asking ----------
  const asked = new Map(); // user → recent ask times (a simple hourly limit)
  route('POST', '/api/commander/ask', async ({ req, body }) => {
    const u = requireUser(req);
    if (!enabled()) throw bad('Ask the Commander is not set up yet: a System Administrator can turn it on in Admin → Settings');
    const now = U.now();
    const times = (asked.get(u.id) || []).filter((t) => now - t < 3600_000);
    if (times.length >= PER_HOUR) throw new HttpError(429, 'that is a lot of questions for one hour; try again a little later');
    times.push(now); asked.set(u.id, times);
    const history = (Array.isArray(body.messages) ? body.messages : []).slice(-12)
      .filter((m) => ['user', 'assistant'].includes(m.role) && typeof m.content === 'string' && m.content.trim())
      .map((m) => ({ role: m.role, content: m.content.slice(0, 6000) }));
    if (!history.length || history.at(-1).role !== 'user') throw bad('ask a question');
    while (history[0]?.role === 'assistant') history.shift();
    const prov = providerId();
    const staff = !!u.is_superadmin || !!providerRole(u);
    const ctx = { staff, sysadmin: !!u.sysadmin, prov, tenantId: String(body.tenantId || '') || null };
    if (!staff && !ctx.tenantId) ctx.tenantId = db.get('SELECT tenant_id FROM memberships WHERE user_id = ? LIMIT 1', u.id)?.tenant_id || null;
    const type = u.sysadmin ? 'System Administrator' : staff ? 'Technician' : 'customer user';
    const page = String(body.page || '').slice(0, 200);
    const nowEt = new Date().toLocaleString('en-US', { timeZone: 'America/New_York', dateStyle: 'full', timeStyle: 'short' });
    const system = `You are "the Commander", the assistant built into SBS Command Center, an MSP platform (RMM, tickets, remote access, VPN, backup, patching, documentation, SLAs and billing) run by ${db.get('SELECT name FROM tenants WHERE id = ?', prov || '')?.name || 'the provider'}.
You are talking with ${u.name || u.email} (${u.email}), a ${type}.${prov ? ` The provider organization's id is ${prov}.` : ''}${!staff && ctx.tenantId ? ` Their organization's id is ${ctx.tenantId}.` : ''} It is ${nowEt} (Eastern). They are on the page ${page || '(unknown)'}.

How to help:
- For how-to and "where is" questions, call search_help first and answer from the article: short numbered steps naming the exact menus and buttons.
- To look things up, use find and api_get (they run with this person's own permissions; a 403 means they may not see it). Never guess data: look it up. Summarize; don't dump JSON.
- To change something, call propose_action. Nothing happens until the person clicks Confirm, so never say it is done. Propose only what they asked for.
- Link pages in the app with markdown links whose target starts with #/, e.g. [Acme's devices](#/t/{tenantId}/machines), [the device](#/t/{tenantId}/device/{nodeId}), [Tickets](#/t/${prov || '{tid}'}/tickets), [SLAs & Contracts](#/t/${prov || '{tid}'}/contracts). To open a ticket, link #/t/{tenantId}/ticket/{ticketId}.
- Never reveal passwords or secrets; for passwords, point to Docs → Passwords.
- Be brief and plain: a sentence or two, then steps or a short list. Use the app's words (Customers, Devices, Tickets, Admin → Settings…).
- If something isn't possible in Command Center, say so plainly.`;
    const actions = [];
    const messages = history.map((m) => ({ ...m }));
    const model = getS().model || DEFAULT_MODEL;
    let reply = '';
    for (let round = 0; round < MAX_ROUNDS; round++) {
      const r = await claude({ model, max_tokens: 1500, system, tools: TOOLS, messages });
      const content = r.content || [];
      const uses = content.filter((c) => c.type === 'tool_use');
      reply = content.filter((c) => c.type === 'text').map((c) => c.text).join('\n').trim();
      if (r.stop_reason !== 'tool_use' || !uses.length) break;
      messages.push({ role: 'assistant', content });
      const results = [];
      for (const t of uses) {
        let out;
        try { out = await runTool(t.name, t.input || {}, req, ctx, actions); } catch (e) { out = `Error: ${e.message}`; }
        results.push({ type: 'tool_result', tool_use_id: t.id, content: String(out) });
      }
      messages.push({ role: 'user', content: results });
      if (round === MAX_ROUNDS - 1) reply = reply || 'That took too many steps; try asking something more specific.';
    }
    audit(ctx.tenantId || prov || null, u.email, 'commander.ask', history.at(-1).content.slice(0, 200), actions.length ? { proposed: actions.map((a) => a.kind) } : '');
    return { reply: reply || 'I could not come up with an answer to that.', actions };
  }, { maxBody: 100_000 });

  // For other parts of Command Center (event log scan suggestions): the same key and model.
  return { enabled, model: () => getS().model || DEFAULT_MODEL, claude };
}

module.exports = { install, ACTIONS, CATALOG, NEVER, DEFAULT_MODEL };
