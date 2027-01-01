'use strict';
/*
 * Import from Atera: customers (with address and details), contacts, devices
 * and tickets with their comments, through Atera's REST API (v3, X-API-KEY).
 *
 * - The provider's admins paste an Atera API token once (stored encrypted).
 * - A preview shows how many of each there are; the import then runs in the
 *   background with progress.
 * - Safe to run again: everything is matched by its Atera ID (customers also
 *   by name the first time), so a second run updates instead of duplicating,
 *   and only adds ticket comments that aren't there yet.
 * - Devices are listed per customer, marked when a SBS Beacon agent with the
 *   same computer name is already installed, so you can see what's left to roll out.
 */
const crypto = require('node:crypto');
const { loadKey, box } = require('./lib/secrets');

const PAGE = 50;

// Atera dates come as "2024-05-01T14:03:00" (UTC, often without a zone).
function when(v) {
  if (!v) return null;
  const s = String(v);
  const t = Date.parse(/[zZ]|[+-]\d\d:?\d\d$/.test(s) ? s : `${s}Z`);
  return Number.isFinite(t) ? t : null;
}
const pick = (o, ...keys) => { for (const k of keys) if (o && o[k] != null && o[k] !== '') return o[k]; return undefined; };
const text = (v, n) => String(v ?? '').replace(/\r\n/g, '\n').trim().slice(0, n);
// Comments and descriptions can be HTML: keep the words and line breaks.
function plain(v, n = 20000) {
  const s = String(v ?? '')
    .replace(/<img[^>]*\bsrc=["']([^"']+)["'][^>]*>/gi, (m, u) => (/^data:/i.test(u) ? '[image]' : `[image: ${u}]`))
    .replace(/<a[^>]*\bhref=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, (m, u, t) => { const label = t.replace(/<[^>]+>/g, '').trim(); return !label || label === u ? u : `${label} (${u})`; })
    .replace(/<\s*br\s*\/?>/gi, '\n').replace(/<\/(p|div|li|tr|h\d)>/gi, '\n').replace(/<li[^>]*>/gi, '• ')
    .replace(/<[^>]+>/g, '')
    .replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'")
    .replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n');
  return text(s, n);
}

// Files linked or shown in an Atera comment (attachments, pasted screenshots).
function fileLinks(html) {
  const out = new Set();
  const s = String(html ?? '');
  for (const m of s.matchAll(/<(?:img|a)\b[^>]*\b(?:src|href)=["'](https?:\/\/[^"']+)["']/gi)) out.add(m[1].replace(/&amp;/g, '&'));
  return [...out].filter((u) => /atera|blob\.core\.windows\.net|amazonaws\.com|\/attachments?\//i.test(u) || /\.(png|jpe?g|gif|bmp|pdf|docx?|xlsx?|csv|txt|log|zip|msg|eml)(\?|$)/i.test(u));
}
const MAX_FILE = 10 * 1024 * 1024; // same limit as uploads
const MAX_FILES = 20;              // per ticket
const MIME = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', bmp: 'image/bmp', pdf: 'application/pdf', txt: 'text/plain', log: 'text/plain', csv: 'text/csv', zip: 'application/zip' };

const STATUS = { open: 'open', pending: 'waiting', resolved: 'resolved', closed: 'closed' };
const PRIORITY = { low: 'low', medium: 'normal', high: 'high', critical: 'urgent' };
const TYPE = { problem: 'problem', bug: 'problem', request: 'request', change: 'change', incident: 'incident', other: 'incident' };
const IMPACT = { noimpact: 'none', minor: 'minor', major: 'major', sitedown: 'site_down', serverissue: 'server_issue', crisis: 'crisis' };
const key = (v) => String(v || '').toLowerCase().replace(/[^a-z]/g, '');

function install(deps) {
  const { route, db, cfg, requireUser, providerId, providerRole, HttpError, bad, audit, U, createTenant, bus } = deps;
  const secrets = box(loadKey(cfg.dbPath));
  const API = (cfg.ateraApi || 'https://app.atera.com/api/v3').replace(/\/+$/, '');
  const gap = cfg.ateraGapMs ?? 120; // stay well under Atera's 700 requests a minute

  const getSetting = () => { try { return JSON.parse(db.get("SELECT value FROM platform_settings WHERE key = 'atera'")?.value || '{}'); } catch { return {}; } };
  const putSetting = (v) => db.run("INSERT INTO platform_settings (key, value) VALUES ('atera', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", JSON.stringify(v));
  const token = () => { const s = getSetting(); return s.token_enc ? secrets.open(s.token_enc) : ''; };

  function requireAdmin(req) {
    const u = requireUser(req);
    if (u.sysadmin) return u;
    throw new HttpError(403, 'only a System Administrator can import from Atera');
  }

  let last = 0;
  async function atera(path, tok = token()) {
    if (!tok) throw bad('add your Atera API token first');
    const wait = last + gap - Date.now();
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
    last = Date.now();
    for (let attempt = 0; ; attempt++) {
      const res = await fetch(`${API}${path}`, { headers: { 'X-API-KEY': tok, accept: 'application/json' }, signal: AbortSignal.timeout(30_000) });
      if (res.status === 429 && attempt < 5) { await new Promise((r) => setTimeout(r, 5000 * (attempt + 1))); continue; }
      if (res.status === 401 || res.status === 403) throw new HttpError(400, 'Atera refused the API token (check it in Atera under Admin → API)');
      if (!res.ok) throw new HttpError(502, `Atera answered ${res.status} for ${path.split('?')[0]}`);
      return res.json();
    }
  }
  async function* pages(path) {
    for (let page = 1; ; page++) {
      const r = await atera(`${path}${path.includes('?') ? '&' : '?'}page=${page}&itemsInPage=${PAGE}`);
      if (Array.isArray(r)) { for (const x of r) yield x; return; }
      const items = r.items || r.Items || [];
      for (const x of items) yield x;
      const total = r.totalPages ?? r.TotalPages;
      if (!items.length || (total != null ? page >= total : items.length < PAGE)) return;
    }
  }
  const count = async (path) => { const r = await atera(`${path}?page=1&itemsInPage=1`); return r.totalItemCount ?? r.TotalItemCount ?? (r.items || []).length; };

  // ---------- mapping ----------
  const mapped = (kind, id) => db.get('SELECT local_id FROM atera_map WHERE kind = ? AND atera_id = ?', kind, String(id))?.local_id || null;
  const setMap = (kind, id, local) => db.run(`INSERT INTO atera_map (kind, atera_id, local_id, imported_at) VALUES (?,?,?,?)
    ON CONFLICT(kind, atera_id) DO UPDATE SET local_id = excluded.local_id, imported_at = excluded.imported_at`, kind, String(id), local, U.now());

  function tenantFor(c) {
    const prov = providerId();
    let tid = mapped('customer', c.CustomerID);
    if (tid && !db.get('SELECT 1 FROM tenants WHERE id = ?', tid)) tid = null; // deleted since
    let created = false;
    if (!tid) {
      const name = text(c.CustomerName, 200) || `Atera customer ${c.CustomerID}`;
      tid = db.get('SELECT id FROM tenants WHERE name = ? COLLATE NOCASE AND id != ?', name, prov || '')?.id;
      if (!tid) { tid = createTenant(name, null, null).id; created = true; }
      setMap('customer', c.CustomerID, tid);
    }
    const p = {
      address: text(c.Address, 300), city: text(c.City, 100), state: text(c.State, 100), zip: text(pick(c, 'ZipCodeStr', 'ZipCode'), 20), country: text(c.Country, 100),
      phone: text(c.Phone, 50), fax: text(c.Fax, 50), website: text(pick(c, 'Links', 'Website'), 300), domain: text(c.Domain, 200).toLowerCase(),
      business_number: text(c.BusinessNumber, 100), notes: plain(c.Notes, 5000),
    };
    db.run(`INSERT INTO customer_profiles (tenant_id, address, city, state, zip, country, phone, fax, website, domain, business_number, notes, atera_id, updated_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET address = excluded.address, city = excluded.city, state = excluded.state,
      zip = excluded.zip, country = excluded.country, phone = excluded.phone, fax = excluded.fax, website = excluded.website, domain = excluded.domain,
      business_number = excluded.business_number, notes = excluded.notes, atera_id = excluded.atera_id, updated_at = excluded.updated_at`,
    tid, p.address, p.city, p.state, p.zip, p.country, p.phone, p.fax, p.website, p.domain, p.business_number, p.notes, String(c.CustomerID), U.now());
    // Email from this domain opens tickets for this customer (unless another customer has it).
    if (/^[a-z0-9.-]+\.[a-z]{2,}$/.test(p.domain)) db.run('INSERT OR IGNORE INTO customer_email_domains (domain, tenant_id) VALUES (?,?)', p.domain, tid);
    return { tid, created };
  }

  function contactFor(tid, c) {
    const name = text([pick(c, 'Firstname', 'FirstName'), pick(c, 'Lastname', 'LastName')].filter(Boolean).join(' '), 200);
    const email = text(c.Email, 200).toLowerCase();
    const phone = text(pick(c, 'Phone'), 50); // mobile goes in its own field below
    let id = mapped('contact', c.EndUserID);
    if (id && !db.get('SELECT 1 FROM contacts WHERE id = ? AND tenant_id = ?', id, tid)) id = null;
    if (!id && email) id = db.get('SELECT id FROM contacts WHERE tenant_id = ? AND email = ? COLLATE NOCASE', tid, email)?.id || null;
    let created = false;
    if (id) db.run('UPDATE contacts SET name = ?, email = ?, phone = ? WHERE id = ?', name || email, email, phone, id);
    else { id = U.id('ct'); db.run('INSERT INTO contacts (id, tenant_id, name, email, phone, created_at) VALUES (?,?,?,?,?,?)', id, tid, name || email, email, phone, when(c.CreatedOn) || U.now()); created = true; }
    // The details: first / last name, job title, mobile, and Atera's "contact person" as the primary contact.
    const first = text(pick(c, 'Firstname', 'FirstName'), 80), last = text(pick(c, 'Lastname', 'LastName'), 80);
    db.run(`INSERT INTO contact_info (contact_id, first_name, last_name, title, mobile, is_primary) VALUES (?,?,?,?,?,?)
      ON CONFLICT(contact_id) DO UPDATE SET first_name = excluded.first_name, last_name = excluded.last_name, title = excluded.title, mobile = excluded.mobile,
      is_primary = MAX(is_primary, excluded.is_primary)`, id, first, last, text(pick(c, 'JobTitle'), 100), text(pick(c, 'MobilePhone'), 50), c.IsContactPerson ? 1 : 0);
    setMap('contact', c.EndUserID, id);
    return created;
  }

  function deviceFor(tid, a) {
    const id = String(pick(a, 'AgentID', 'DeviceGuid'));
    db.run(`INSERT INTO atera_devices (atera_id, tenant_id, name, os, last_seen, last_user, ip, vendor, model, serial, online, imported_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(atera_id) DO UPDATE SET tenant_id = excluded.tenant_id, name = excluded.name, os = excluded.os,
      last_seen = excluded.last_seen, last_user = excluded.last_user, ip = excluded.ip, vendor = excluded.vendor, model = excluded.model,
      serial = excluded.serial, online = excluded.online, imported_at = excluded.imported_at`,
    id, tid, text(pick(a, 'MachineName', 'AgentName'), 200), text(pick(a, 'OS', 'OSType'), 200), when(a.LastSeen), text(a.LastLoginUser, 200),
    text(pick(a, 'ReportedFromIP', 'IpAddresses'), 200), text(a.Vendor, 100), text(pick(a, 'VendorBrandModel', 'Model'), 200), text(a.VendorSerialNumber, 100),
    a.Online ? 1 : 0, U.now());
  }

  const userByEmail = (email) => (email ? db.get('SELECT id, name FROM users WHERE email = ? COLLATE NOCASE', String(email))?.id || null : null);
  const nextNumber = () => (db.get('SELECT MAX(number) AS n FROM tickets').n || 1000) + 1;

  function ticketFor(tid, t) {
    const status = STATUS[key(t.TicketStatus)] || 'open';
    const priority = PRIORITY[key(t.TicketPriority)] || 'normal';
    const created = when(t.TicketCreatedDate) || U.now();
    const resolved = ['resolved', 'closed'].includes(status) ? when(pick(t, 'TicketResolvedDate', 'TicketClosedDate', 'LastModified')) || created : null;
    const requester = text([t.EndUserFirstName, t.EndUserLastName].filter(Boolean).join(' '), 200);
    const assignee = userByEmail(t.TechnicianEmail);
    const subject = text(t.TicketTitle, 300) || `Atera ticket ${t.TicketID}`;
    let id = mapped('ticket', t.TicketID);
    if (id && !db.get('SELECT 1 FROM tickets WHERE id = ?', id)) id = null;
    let isNew = false;
    if (id) {
      db.run(`UPDATE tickets SET tenant_id = ?, subject = ?, status = ?, priority = ?, requester_name = ?, requester_email = ?, assignee_id = COALESCE(?, assignee_id),
        updated_at = MAX(updated_at, ?), resolved_at = ? WHERE id = ?`, tid, subject, status, priority, requester, text(t.EndUserEmail, 200).toLowerCase(), assignee, created, resolved, id);
    } else {
      id = U.id('tk');
      isNew = true;
      db.run(`INSERT INTO tickets (id, tenant_id, number, subject, status, priority, requester_name, requester_email, assignee_id, source, created_at, updated_at, resolved_at)
        VALUES (?,?,?,?,?,?,?,?,?, 'web', ?,?,?)`, id, tid, nextNumber(), subject, status, priority, requester, text(t.EndUserEmail, 200).toLowerCase(), assignee, created, created, resolved);
      setMap('ticket', t.TicketID, id);
    }
    db.run(`INSERT INTO ticket_props (ticket_id, type, impact, grp, due_at) VALUES (?,?,?, '', NULL)
      ON CONFLICT(ticket_id) DO UPDATE SET type = excluded.type, impact = excluded.impact`, id, TYPE[key(t.TicketType)] || 'incident', IMPACT[key(t.TicketImpact)] || 'none');
    return { id, isNew, requester, email: text(t.EndUserEmail, 200).toLowerCase(), created, first: plain(t.FirstComment), number: pick(t, 'TicketNumber', 'TicketID') };
  }

  function addComment(ticketId, c) {
    const body = plain(pick(c, 'Comment', 'CommentText', 'Text', 'Body'));
    if (!body) return false;
    const at = when(pick(c, 'Date', 'CommentTimestampUTC', 'CreatedOn', 'CommentDate')) || U.now();
    if (db.get('SELECT 1 FROM ticket_comments WHERE ticket_id = ? AND created_at = ? AND body = ?', ticketId, at, body)) return false;
    const tech = pick(c, 'TechnicianFullName');
    const name = text(tech || [pick(c, 'FirstName', 'EndUserFirstName'), pick(c, 'LastName', 'EndUserLastName')].filter(Boolean).join(' '), 200);
    const email = text(pick(c, 'Email', 'TechnicianEmail', 'EndUserEmail'), 200).toLowerCase();
    db.run(`INSERT INTO ticket_comments (id, ticket_id, author_id, author_name, author_email, body, internal, via, created_at)
      VALUES (?,?,?,?,?,?,?, 'atera', ?)`, U.id('tc'), ticketId, userByEmail(email), name, email, body, c.IsInternal ? 1 : 0, at);
    db.run('UPDATE tickets SET updated_at = MAX(updated_at, ?) WHERE id = ?', at, ticketId);
    return true;
  }

  // A work-hours record from Atera -> a time entry on the ticket (matched by its Atera ID).
  function addTime(ticketId, w) {
    const aid = pick(w, 'WorkHoursID', 'WorkHourID', 'WorkhoursRecordID', 'ID', 'Id');
    if (aid != null && mapped('time', `${ticketId}:${aid}`)) return false;
    const start = when(pick(w, 'StartWorkHour', 'StartWorkhour', 'StartTime', 'Start'));
    let end = when(pick(w, 'EndWorkHour', 'EndWorkhour', 'EndTime', 'End'));
    let sec = end && start ? Math.round((end - start) / 1000) : 0;
    const hours = Number(pick(w, 'WorkHours', 'Hours', 'TotalHours', 'Duration'));
    if (!(sec > 0) && hours > 0) sec = Math.round(hours * 3600);
    const mins = Number(pick(w, 'TotalMinutes', 'Minutes'));
    if (!(sec > 0) && mins > 0) sec = Math.round(mins * 60);
    if (!(sec > 0)) return false;
    const st = start || end - sec * 1000 || U.now();
    end = end || st + sec * 1000;
    const note = plain(pick(w, 'Description', 'Comment', 'Comments', 'Note', 'Notes'), 2000);
    if (aid == null && db.get('SELECT 1 FROM ticket_time WHERE ticket_id = ? AND started_at = ? AND seconds = ?', ticketId, st, sec)) return false;
    const email = text(pick(w, 'TechnicianEmail', 'Email'), 200).toLowerCase();
    const user = email ? db.get('SELECT id, name FROM users WHERE email = ? COLLATE NOCASE', email) : null;
    const billable = pick(w, 'Billable', 'Billiable', 'IsBillable', 'IsBilliable');
    const rate = Number(pick(w, 'RateAmount', 'Rate', 'HourlyRate', 'Amount'));
    db.run(`INSERT INTO ticket_time (id, ticket_id, user_id, user_name, seconds, note, billable, rate_id, rate_name, rate_price, started_at, ended_at, created_at)
      VALUES (?,?,?,?,?,?,?,NULL,?,?,?,?,?)`, U.id('ttm'), ticketId, user?.id || null, text(pick(w, 'TechnicianFullName', 'TechnicianName') || user?.name || email, 200),
    sec, note, billable === false || billable === 0 || billable === 'false' ? 0 : 1, text(pick(w, 'RateName', 'Rate Name', 'ContractName'), 100),
    Number.isFinite(rate) && rate > 0 ? rate : null, st, end, U.now());
    if (aid != null) setMap('time', `${ticketId}:${aid}`, ticketId);
    return true;
  }

  // Downloads a file linked from a comment and attaches it to the ticket. Atera's API has no
  // attachment list, so this covers files linked or pasted into the conversation.
  async function addFile(ticketId, url, internal, by) {
    if (mapped('file', `${ticketId}:${url}`)) return false;
    // Only public https links, checked at every redirect: never fetch this server's network or cloud metadata.
    const safe = (x) => {
      let v;
      try { v = new URL(x); } catch { return null; }
      if (cfg.ateraFilesAnyHost) return v;
      const ipLike = /^[\d.]+$|^\[|:/.test(v.hostname) || /^(localhost|.*\.local|.*\.internal)$/i.test(v.hostname);
      return v.protocol === 'https:' && !ipLike ? v : null;
    };
    if (db.get('SELECT COUNT(*) AS c FROM ticket_files WHERE ticket_id = ?', ticketId).c >= MAX_FILES) return false;
    const tok = token();
    let res, at = safe(url);
    for (let hop = 0; at && hop < 4; hop++) {
      // Atera's own links may need the API key; other storage links (signed URLs) must not get it.
      const own = at.hostname === 'atera.com' || at.hostname.endsWith('.atera.com') || at.href.startsWith(API);
      try { res = await fetch(at, { headers: own ? { 'X-API-KEY': tok } : {}, redirect: 'manual', signal: AbortSignal.timeout(60_000) }); } catch { return false; }
      if (res.status >= 300 && res.status < 400 && res.headers.get('location')) { at = safe(new URL(res.headers.get('location'), at).href); res = null; continue; }
      break;
    }
    if (!res || !res.ok) return false;
    const len = +res.headers.get('content-length') || 0;
    if (len > MAX_FILE) return false;
    const buf = Buffer.from(await res.arrayBuffer());
    if (!buf.length || buf.length > MAX_FILE) return false;
    const type = (res.headers.get('content-type') || '').split(';')[0].trim();
    if (/text\/html/i.test(type)) return false; // a sign-in page, not the file
    const cd = /filename\*?=(?:UTF-8'')?["']?([^"';]+)/i.exec(res.headers.get('content-disposition') || '');
    const dec = (x) => { try { return decodeURIComponent(x); } catch { return x; } };
    let name = dec(cd ? cd[1] : new URL(url).pathname.split('/').pop() || 'attachment');
    name = name.replace(/[\\/:*?"<>|\x00-\x1f]/g, '_').slice(0, 200) || 'attachment';
    const ext = (name.split('.').pop() || '').toLowerCase();
    db.run('INSERT INTO ticket_files (id, ticket_id, name, type, size, data, internal, uploaded_by, created_at) VALUES (?,?,?,?,?,?,?,?,?)',
      U.id('tf'), ticketId, name, type || MIME[ext] || 'application/octet-stream', buf.length, buf, internal ? 1 : 0, by || 'Atera import', U.now());
    setMap('file', `${ticketId}:${url}`, ticketId);
    return true;
  }

  // ---------- the import job ----------
  let job = null; // { running, phase, done, total, counts, errors, startedAt, finishedAt, by }

  async function runImport(what, by) {
    const counts = { customers: 0, newCustomers: 0, contacts: 0, newContacts: 0, devices: 0, tickets: 0, newTickets: 0, comments: 0, timeEntries: 0, files: 0, filesFailed: 0, skipped: 0 };
    job = { running: true, phase: 'customers', done: 0, total: 0, counts, errors: [], startedAt: U.now(), finishedAt: null, by };
    const step = (phase, total) => { job.phase = phase; job.done = 0; job.total = total; };
    const err = (m) => { if (job.errors.length < 50) job.errors.push(m); };
    const prov = providerId();
    try {
      step('customers', await count('/customers'));
      const byAtera = new Map();
      for await (const c of pages('/customers')) {
        try {
          const r = db.tx(() => tenantFor(c));
          byAtera.set(String(c.CustomerID), r.tid);
          counts.customers++; if (r.created) counts.newCustomers++;
        } catch (e) { err(`customer ${c.CustomerName}: ${e.message}`); }
        job.done++;
      }
      const tidOf = (id) => byAtera.get(String(id)) || mapped('customer', id);

      if (what.contacts) {
        step('contacts', await count('/contacts'));
        for await (const c of pages('/contacts')) {
          const tid = tidOf(c.CustomerID);
          if (tid) { try { if (db.tx(() => contactFor(tid, c))) counts.newContacts++; counts.contacts++; } catch (e) { err(`contact ${c.Email}: ${e.message}`); } } else counts.skipped++;
          job.done++;
        }
      }
      if (what.devices) {
        step('devices', await count('/agents'));
        for await (const a of pages('/agents')) {
          const tid = tidOf(a.CustomerID);
          if (tid) { try { deviceFor(tid, a); counts.devices++; } catch (e) { err(`device ${a.MachineName}: ${e.message}`); } } else counts.skipped++;
          job.done++;
        }
      }
      if (what.tickets) {
        step('tickets', await count('/tickets'));
        for await (const t of pages('/tickets')) {
          const tid = tidOf(t.CustomerID) || prov;
          if (!tid) { counts.skipped++; job.done++; continue; }
          try {
            const r = db.tx(() => ticketFor(tid, t));
            counts.tickets++; if (r.isNew) counts.newTickets++;
            let comments = [];
            try { for await (const c of pages(`/tickets/${encodeURIComponent(t.TicketID)}/comments`)) comments.push(c); } catch (e) { err(`ticket ${r.number} comments: ${e.message}`); }
            comments = comments.sort((a, b) => (when(pick(a, 'Date', 'CommentTimestampUTC', 'CreatedOn')) || 0) - (when(pick(b, 'Date', 'CommentTimestampUTC', 'CreatedOn')) || 0));
            db.tx(() => {
              // The ticket's description, when Atera gives it apart from the comments.
              if (r.first && !comments.some((c) => plain(pick(c, 'Comment', 'CommentText', 'Text', 'Body')) === r.first)) {
                if (addComment(r.id, { Comment: r.first, Date: new Date(r.created).toISOString(), FirstName: r.requester, Email: r.email })) counts.comments++;
              }
              for (const c of comments) if (addComment(r.id, c)) counts.comments++;
            });
            if (what.time) {
              try {
                const recs = [];
                for await (const w of pages(`/tickets/${encodeURIComponent(t.TicketID)}/workhoursrecords`)) recs.push(w);
                db.tx(() => { for (const w of recs) if (addTime(r.id, w)) counts.timeEntries++; });
              } catch (e) { err(`ticket ${r.number} time entries: ${e.message}`); }
            }
            if (what.files) {
              const links = [];
              for (const c of comments) for (const u of fileLinks(pick(c, 'Comment', 'CommentText', 'Text', 'Body'))) links.push([u, !!c.IsInternal, text(pick(c, 'TechnicianFullName') || pick(c, 'Email'), 200)]);
              for (const u of fileLinks(t.FirstComment)) links.push([u, false, r.requester]);
              for (const [u, internal, by] of links) {
                if (mapped('file', `${r.id}:${u}`)) continue;
                if (await addFile(r.id, u, internal, by)) counts.files++; else counts.filesFailed++;
              }
            }
          } catch (e) { err(`ticket ${t.TicketID}: ${e.message}`); }
          job.done++;
        }
      }
      job.phase = 'done';
    } catch (e) {
      err(e.message);
      job.phase = 'failed';
    }
    job.running = false;
    job.finishedAt = U.now();
    if (prov) audit(prov, by, 'atera.import', '', counts);
    const s = getSetting();
    putSetting({ ...s, lastImport: { at: job.finishedAt, phase: job.phase, counts, errors: job.errors.slice(0, 10), by } });
    bus.emit('atera');
  }

  // ---------- routes (provider admins only) ----------
  const status = () => {
    const s = getSetting();
    return { configured: !!s.token_enc, tokenHint: s.hint || null, lastImport: s.lastImport || null, job: job && { ...job, errors: job.errors.slice(0, 20) } };
  };
  route('GET', '/api/atera', ({ req }) => { requireAdmin(req); return status(); });

  route('PUT', '/api/atera/token', async ({ req, body }) => {
    const u = requireAdmin(req);
    const tok = String(body.token || '').trim();
    if (!tok) throw bad('paste your Atera API token');
    await atera('/customers?page=1&itemsInPage=1', tok); // check it works
    putSetting({ ...getSetting(), token_enc: secrets.seal(tok), hint: `…${tok.slice(-4)}` });
    if (providerId()) audit(providerId(), u.email, 'atera.token', '', 'set');
    return status();
  });
  route('DELETE', '/api/atera/token', ({ req }) => {
    const u = requireAdmin(req);
    const s = getSetting(); delete s.token_enc; delete s.hint; putSetting(s);
    if (providerId()) audit(providerId(), u.email, 'atera.token', '', 'removed');
    return status();
  });

  route('POST', '/api/atera/preview', async ({ req }) => {
    requireAdmin(req);
    const [customers, contacts, devices, tickets] = await Promise.all(['/customers', '/contacts', '/agents', '/tickets'].map((p) => count(p).catch(() => null)));
    let already = 0;
    for await (const c of pages('/customers')) {
      const tid = mapped('customer', c.CustomerID);
      if ((tid && db.get('SELECT 1 FROM tenants WHERE id = ?', tid)) || db.get('SELECT 1 FROM tenants WHERE name = ? COLLATE NOCASE AND id != ?', text(c.CustomerName, 200), providerId() || '')) already++;
    }
    return { customers, existingCustomers: already, contacts, devices, tickets };
  });

  route('POST', '/api/atera/import', ({ req, body }) => {
    const u = requireAdmin(req);
    if (!token()) throw bad('add your Atera API token first');
    if (job?.running) throw new HttpError(409, 'an import is already running');
    const what = { contacts: body.contacts !== false, devices: body.devices !== false, tickets: body.tickets !== false };
    what.time = what.tickets && body.time !== false;
    what.files = what.tickets && body.files !== false;
    runImport(what, u.email); // runs in the background; GET /api/atera shows progress
    return status();
  });

  // Devices Atera knows for a customer, and whether the SBS Beacon agent is on each.
  route('GET', '/api/atera/devices', ({ req }) => {
    requireAdmin(req);
    const rows = db.all(`SELECT d.*, t.name AS customer FROM atera_devices d JOIN tenants t ON t.id = d.tenant_id ORDER BY t.name, d.name`);
    const names = new Map();
    for (const n of db.all('SELECT tenant_id, lower(name) AS a, lower(hostname) AS b FROM nodes')) {
      for (const x of [n.a, n.b]) if (x) names.set(`${n.tenant_id}|${x.split('.')[0]}`, true);
    }
    return rows.map((d) => ({
      id: d.atera_id, tenantId: d.tenant_id, customer: d.customer, name: d.name, os: d.os, lastSeen: d.last_seen, lastUser: d.last_user,
      ip: d.ip, vendor: d.vendor, model: d.model, serial: d.serial, online: !!d.online,
      installed: names.has(`${d.tenant_id}|${String(d.name || '').toLowerCase().split('.')[0]}`),
    }));
  });

  // A customer's details (address, phone, website…): filled by the import, editable by technicians.
  route('GET', '/api/t/:tid/profile', ({ req, p }) => {
    deps.requireRole(req, p.tid, 'member');
    const r = db.get('SELECT * FROM customer_profiles WHERE tenant_id = ?', p.tid) || {};
    const x = db.get('SELECT * FROM customer_profile_extra WHERE tenant_id = ?', p.tid) || {};
    return { address: r.address || '', city: r.city || '', state: r.state || '', zip: r.zip || '', country: r.country || '', phone: r.phone || '', fax: r.fax || '',
      website: r.website || '', domain: r.domain || '', businessNumber: r.business_number || '', notes: r.notes || '', fromAtera: !!r.atera_id,
      color: x.color || '', publicIp: x.public_ip || '' };
  });
  // Every customer's color (for the badges and lists).
  route('GET', '/api/tenant-colors', ({ req }) => {
    requireUser(req);
    return Object.fromEntries(db.all("SELECT tenant_id, color FROM customer_profile_extra WHERE color != ''").map((r) => [r.tenant_id, r.color]));
  });
  route('PUT', '/api/t/:tid/profile', ({ req, p, body }) => {
    (deps.requireCustomerEdit || ((r, t) => deps.requireRole(r, t, 'admin')))(req, p.tid);
    const f = (k, n) => text(body[k], n);
    db.run(`INSERT INTO customer_profiles (tenant_id, address, city, state, zip, country, phone, fax, website, domain, business_number, notes, updated_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET address = excluded.address, city = excluded.city, state = excluded.state, zip = excluded.zip,
      country = excluded.country, phone = excluded.phone, fax = excluded.fax, website = excluded.website, domain = excluded.domain,
      business_number = excluded.business_number, notes = excluded.notes, updated_at = excluded.updated_at`,
    p.tid, f('address', 300), f('city', 100), f('state', 100), f('zip', 20), f('country', 100), f('phone', 50), f('fax', 50), f('website', 300), f('domain', 200).toLowerCase(),
    f('businessNumber', 100), f('notes', 5000), U.now());
    if (body.color !== undefined || body.publicIp !== undefined) {
      const cur = db.get('SELECT * FROM customer_profile_extra WHERE tenant_id = ?', p.tid) || {};
      let color = body.color === undefined ? (cur.color || '') : String(body.color || '').trim();
      if (color && !/^#[0-9a-f]{6}$/i.test(color)) {
        if (/^#?[0-9a-f]{3}$/i.test(color)) color = `#${color.replace('#', '').split('').map((c) => c + c).join('')}`;
        else if (/^[0-9a-f]{6}$/i.test(color)) color = `#${color}`;
        else throw deps.bad('the color must be a hex code like #1f6feb');
      }
      const ips = body.publicIp === undefined ? (cur.public_ip || '') : String(body.publicIp || '').split(/[\s,;]+/).filter(Boolean).slice(0, 10);
      if (Array.isArray(ips)) for (const ip of ips) if (!/^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(ip) && !/^[0-9a-f:]+(\/\d{1,3})?$/i.test(ip)) throw deps.bad(`"${ip}" is not an IP address`);
      db.run(`INSERT INTO customer_profile_extra (tenant_id, color, public_ip) VALUES (?,?,?)
        ON CONFLICT(tenant_id) DO UPDATE SET color = excluded.color, public_ip = excluded.public_ip`, p.tid, color.toLowerCase(), Array.isArray(ips) ? ips.join(', ') : ips);
    }
    audit(p.tid, requireUser(req).email, 'customer.profile', '');
    return { ok: true };
  });

  return { status };
}

module.exports = { install, plain, when, fileLinks };
