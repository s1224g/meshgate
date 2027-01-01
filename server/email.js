'use strict';
/*
 * Ticket email through Postmark (https://postmarkapp.com).
 *
 * Out: the requester gets a receipt for a new ticket, every public reply from a
 * technician, and a note when it is resolved; the assigned technician gets
 * customer replies. Subjects carry "[#1001]" and Reply-To carries a signed
 * address, so a reply lands on the right ticket.
 *
 * In: Postmark posts each email for support@ (forwarded to Postmark's inbound
 * address) to /api/email/inbound/<secret>. A reply joins its ticket when the
 * signed address matches, or when the subject names the ticket and the sender
 * is its requester, a login of that customer, or a technician. Anything else
 * opens a new ticket for the sender's organization — by login, then by contact.
 * With "contacts only" on (the default), mail from anyone who isn't a contact,
 * a customer's login or a technician gets a polite refusal instead; with it off,
 * the customer's email domains and then the provider catch the rest.
 */
const crypto = require('node:crypto');
const { loadKey, box } = require('./lib/secrets');

const S = { token: 'email_token_enc', from: 'email_from', inbound: 'email_inbound_address', secret: 'email_inbound_secret', lastError: 'email_last_error', contactsOnly: 'email_contacts_only' };
const MAX_BODY = 20_000;

function install(deps) {
  const { route, db, cfg, requireUser, providerId, providerRole, HttpError, bad, audit, U, bus, tickets } = deps;
  const secrets = box(loadKey(cfg.dbPath));
  const api = (cfg.postmarkApi || 'https://api.postmarkapp.com').replace(/\/$/, '');
  const get = (k) => db.get('SELECT value FROM platform_settings WHERE key = ?', k)?.value || '';
  const put = (k, v) => (v === null ? db.run('DELETE FROM platform_settings WHERE key = ?', k)
    : db.run('INSERT INTO platform_settings (key, value) VALUES (?,?) ON CONFLICT (key) DO UPDATE SET value = excluded.value', k, String(v)));
  if (!get(S.secret)) put(S.secret, U.token('mgi', 24).slice(4));
  const token = () => { try { return get(S.token) ? secrets.open(get(S.token)) : ''; } catch { return ''; } };
  const configured = () => !!(token() && get(S.from));
  const base = () => cfg.portalUrl?.() || cfg.publicUrl || ''; // links customers follow: the customer portal's address when there is one
  const isEmail = (e) => /^[^\s@<>]{1,64}@[^\s@<>]{1,190}\.[^\s@<>]{2,}$/.test(String(e || ''));
  const sig = (n) => crypto.createHmac('sha256', get(S.secret)).update(`ticket:${n}`).digest('hex').slice(0, 10);

  function canManage(user) { return !!user.sysadmin; } // System Administrators only

  // ---------- sending ----------
  function replyTo(number) {
    const inbound = get(S.inbound);
    if (!inbound || !inbound.includes('@')) return get(S.from);
    const [local, domain] = inbound.split('@');
    return `${local}+t${number}.${sig(number)}@${domain}`;
  }
  async function send({ to, subject, text, number, html, attachments }) {
    if (!configured() || !isEmail(to)) return false;
    const from = get(S.from);
    if (to.toLowerCase() === from.toLowerCase().replace(/^.*</, '').replace(/>$/, '')) return false; // never mail ourselves
    try {
      const res = await fetch(`${api}/email`, {
        method: 'POST',
        headers: { accept: 'application/json', 'content-type': 'application/json', 'X-Postmark-Server-Token': token() },
        body: JSON.stringify({ From: from, To: to, Subject: subject, TextBody: text, HtmlBody: html || undefined, Attachments: attachments || undefined, ReplyTo: number ? replyTo(number) : undefined, MessageStream: 'outbound',
          Headers: [{ Name: 'Auto-Submitted', Value: 'auto-generated' }] }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || data.ErrorCode) throw new Error(data.Message || `HTTP ${res.status}`);
      put(S.lastError, null);
      return true;
    } catch (e) {
      put(S.lastError, `${new Date().toISOString()} sending to ${to}: ${e.message}`);
      console.error('email:', e.message);
      return false;
    }
  }
  const footer = (t, tech) => { const b = tech ? cfg.publicUrl || '' : base(); return `\n\n---\nTicket #${t.number}: ${t.subject}\nReply to this email to add to the ticket.${b ? `\nOr open it: ${b}/#/t/${t.tenant_id}/tickets` : ''}`; };

  // ---------- email templates (Admin → Ticket settings → Email templates) ----------
  // The wording of each ticket email, a signature, and your logo at the top. "[#{number}]" always stays in
  // the subject: it is how replies find their ticket.
  const TPL_KEY = 'email_templates';
  const TPL_DEFAULTS = {
    created: { subject: '[#{number}] {subject}', body: 'Hello {requester_first},\n\nWe received your request and opened ticket #{number}. A technician will be in touch.\n\nYou wrote:\n{message}' },
    reply: { subject: 'Re: [#{number}] {subject}', body: '{technician} wrote:\n\n{message}' },
    resolved: { subject: 'Resolved: [#{number}] {subject}', body: 'Ticket #{number} is resolved. If something is still not right, just reply to this email and it reopens.' },
    toTech: { subject: 'Re: [#{number}] {subject}', body: '{requester} replied on ticket #{number}:\n\n{message}' },
    signature: '', logo: false,
  };
  const TPL_KINDS = ['created', 'reply', 'resolved', 'toTech'];
  const TPL_VARS = ['number', 'subject', 'requester', 'requester_first', 'customer', 'technician', 'message', 'link'];
  function templates() {
    let v = null;
    try { v = JSON.parse(get(TPL_KEY) || 'null'); } catch { /* defaults */ }
    const out = { ...TPL_DEFAULTS, ...(v || {}) };
    for (const k of TPL_KINDS) out[k] = { ...TPL_DEFAULTS[k], ...(v?.[k] || {}) };
    return out;
  }
  const fill = (s, vars) => String(s).replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k] ?? '') : m));
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  function logoFile() {
    const prov = providerId();
    const l = prov && db.get('SELECT type, data FROM tenant_logos WHERE tenant_id = ?', prov);
    if (l) return { type: l.type, data: Buffer.from(l.data) };
    try { return { type: 'image/png', data: require('node:fs').readFileSync(require('node:path').join(__dirname, 'public', 'logo.png')) }; } catch { return null; }
  }
  // Builds one email: subject, text, and (with the logo on) an HTML copy with the logo attached inline.
  function compose(kind, vars, t, tpl = templates()) {
    const x = tpl[kind];
    let subject = fill(x.subject, vars).replace(/[\r\n]+/g, ' ').trim();
    if (!subject.includes(`[#${vars.number}]`)) subject = `${subject} [#${vars.number}]`;
    const toCustomer = kind !== 'toTech';
    const main = fill(x.body, vars).trim();
    const sigText = toCustomer && tpl.signature ? `\n\n${fill(tpl.signature, vars).trim()}` : '';
    const foot = t ? footer(t, !toCustomer) : '';
    const text = `${main}${sigText}${foot}`;
    if (!tpl.logo) return { subject, text };
    const logo = logoFile();
    const para = (s) => esc(s).replace(/\n/g, '<br>');
    const html = `<!doctype html><html><body style="margin:0;padding:24px;background:#f5f7fa;font-family:Segoe UI,Arial,sans-serif;color:#1f2937;font-size:15px;line-height:1.5">
<div style="max-width:620px;margin:0 auto;background:#fff;border:1px solid #e5e7eb;border-radius:10px;padding:24px">
${logo ? '<img src="cid:logo" alt="" style="max-height:56px;max-width:220px;margin-bottom:18px">' : ''}
<div>${para(main)}</div>
${sigText ? `<div style="margin-top:18px;color:#374151">${para(sigText.trim())}</div>` : ''}
${foot ? `<div style="margin-top:22px;padding-top:12px;border-top:1px solid #e5e7eb;color:#6b7280;font-size:13px">${para(foot.replace(/^\s*---\s*/, ''))}</div>` : ''}
</div></body></html>`;
    const attachments = logo ? [{ Name: logo.type === 'image/png' ? 'logo.png' : 'logo', Content: logo.data.toString('base64'), ContentType: logo.type, ContentID: 'cid:logo' }] : undefined;
    return { subject, text, html, attachments };
  }
  function varsFor(t, extra = {}) {
    const customer = db.get('SELECT name FROM tenants WHERE id = ?', t.tenant_id)?.name || '';
    const tech = t.assignee_id ? db.get('SELECT name, email FROM users WHERE id = ?', t.assignee_id) : null;
    const requester = t.requester_name || t.requester_email || '';
    return {
      number: t.number, subject: t.subject, requester, requester_first: (t.requester_name || '').split(/\s+/)[0] || 'there', customer,
      technician: tech?.name || tech?.email || 'Your technician', message: '', link: base() ? `${base()}/#/t/${t.tenant_id}/tickets` : '', ...extra,
    };
  }
  const mail = (kind, to, t, extra) => send({ to, number: t.number, ...compose(kind, varsFor(t, extra), t) });

  bus.on('ticket:event', (e) => {
    if (!configured()) return;
    const t = db.get('SELECT * FROM tickets WHERE id = ?', e.ticketId);
    if (!t) return;
    if (e.type === 'created' && t.source !== 'alert' && t.requester_email) {
      const first = db.get('SELECT * FROM ticket_comments WHERE ticket_id = ? ORDER BY created_at LIMIT 1', t.id);
      mail('created', t.requester_email, t, { message: first?.body || '' });
    }
    if (e.type === 'comment' && !e.internal) {
      const c = db.get('SELECT * FROM ticket_comments WHERE id = ?', e.commentId);
      if (!c) return;
      if (e.byTech && t.requester_email && t.requester_email.toLowerCase() !== c.author_email.toLowerCase()) {
        mail('reply', t.requester_email, t, { message: c.body, technician: c.author_name || 'Your technician' });
      }
      if (!e.byTech && t.assignee_id) {
        const a = db.get('SELECT email FROM users WHERE id = ?', t.assignee_id);
        if (a && a.email.toLowerCase() !== c.author_email.toLowerCase()) {
          mail('toTech', a.email, t, { message: c.body, requester: c.author_name || c.author_email });
        }
      }
    }
    if (e.type === 'resolved' && t.requester_email) mail('resolved', t.requester_email, t);
  });

  // ---------- receiving (Postmark inbound webhook) ----------
  const seen = new Map(); // MessageID -> time (duplicates from webhook retries)
  const refused = new Map(); // sender -> time we last told them they can't open tickets
  const contactsOnly = () => get(S.contactsOnly) !== '0';
  route('POST', '/api/email/inbound/:secret', ({ p, body }) => {
    const want = Buffer.from(get(S.secret)), got = Buffer.from(String(p.secret));
    if (want.length !== got.length || !crypto.timingSafeEqual(want, got)) throw new HttpError(404, 'no such endpoint');
    const id = String(body.MessageID || '');
    for (const [k, at] of seen) if (U.now() - at > 86400_000) seen.delete(k);
    if (id && seen.has(id)) return { ok: true, duplicate: true };
    if (id) seen.set(id, U.now());
    const from = String(body.FromFull?.Email || body.From || '').trim().toLowerCase().replace(/^.*</, '').replace(/>.*$/, '');
    const name = String(body.FromFull?.Name || body.FromName || '').trim().slice(0, 120);
    if (!isEmail(from)) return { ok: true, ignored: 'no sender' };
    const headers = Object.fromEntries((Array.isArray(body.Headers) ? body.Headers : []).map((h) => [String(h.Name).toLowerCase(), String(h.Value)]));
    const auto = (headers['auto-submitted'] && headers['auto-submitted'] !== 'no') || /bulk|junk|auto_reply|list/i.test(headers.precedence || '') || headers['x-autoreply'] || headers['x-autorespond'];
    if (auto) return { ok: true, ignored: 'automatic reply' };
    if (from === get(S.from).toLowerCase().replace(/^.*</, '').replace(/>$/, '')) return { ok: true, ignored: 'our own address' };
    const subject = String(body.Subject || '').replace(/[\r\n]+/g, ' ').trim().slice(0, 200) || '(no subject)';
    const text = String(body.StrippedTextReply || body.TextBody || '').replace(/\r\n/g, '\n').trim().slice(0, MAX_BODY) || '(empty message)';
    const user = db.get('SELECT * FROM users WHERE email = ? COLLATE NOCASE', from);

    // 1) A reply: signed reply address, or [#n] in the subject from someone who belongs on it.
    let t = null;
    const hash = /^t(\d+)\.([0-9a-f]{10})$/.exec(String(body.MailboxHash || ''));
    if (hash && hash[2] === sig(+hash[1])) t = db.get('SELECT * FROM tickets WHERE number = ?', +hash[1]);
    if (!t) {
      const m = /\[#(\d+)\]/.exec(subject);
      const cand = m && db.get('SELECT * FROM tickets WHERE number = ?', +m[1]);
      if (cand && (cand.requester_email.toLowerCase() === from || (user && (tickets.isTech(user, cand.tenant_id)
        || db.get('SELECT 1 FROM memberships WHERE tenant_id = ? AND user_id = ?', cand.tenant_id, user.id))))) t = cand;
    }
    if (t) {
      const byTech = !!user && tickets.isTech(user, t.tenant_id);
      tickets.addComment(t, { authorId: user?.id || null, name: user?.name || name || from, email: from, body: text, via: 'email', byTech });
      return { ok: true, ticket: t.number, reply: true };
    }
    // 2) A new request: whose is it?
    const prov = providerId();
    const domainTid = db.get('SELECT tenant_id FROM customer_email_domains WHERE domain = ?', from.split('@')[1])?.tenant_id || null;
    let tid = null, known = false;
    if (user) {
      const orgs = db.all('SELECT tenant_id FROM memberships WHERE user_id = ?', user.id).map((r) => r.tenant_id);
      const cust = orgs.filter((x) => x !== prov);
      if (cust.length === 1) tid = cust[0];
      else if (cust.length > 1) tid = cust.includes(domainTid) ? domainTid : cust[0];
      known = orgs.length > 0 || !!user.is_superadmin;
    }
    if (!tid) {
      const orgs = db.all('SELECT DISTINCT tenant_id FROM contacts WHERE lower(email) = ?', from).map((r) => r.tenant_id);
      if (orgs.length) { tid = orgs.includes(domainTid) ? domainTid : orgs[0]; known = true; }
    }
    if (!known && contactsOnly()) {
      // Not a contact: say so (at most once a day per sender, so two auto-responders can't ping-pong).
      for (const [k, at] of refused) if (U.now() - at > 86400_000) refused.delete(k);
      if (!refused.has(from)) {
        refused.set(from, U.now());
        send({ to: from, subject: `Re: ${subject}`,
          text: `Hello${name ? ` ${name}` : ''},\n\nWe couldn't open a ticket from your email: you don't have permission to enter tickets. Please contact your administrator to be added as a contact.\n\nYour message was not saved.` });
      }
      audit(prov || null, from, 'ticket.email_refused', subject, 'not a contact');
      return { ok: true, refused: 'not a contact' };
    }
    if (!tid) tid = domainTid;
    if (!tid) tid = prov || db.get('SELECT id FROM tenants ORDER BY created_at LIMIT 1')?.id;
    if (!tid) return { ok: true, ignored: 'no organization' };
    const n = tickets.create({ tid, subject, body: text, requester: { name: name || from, email: from, userId: user?.id || null }, source: 'email', author: { id: user?.id, name: name || from, email: from } });
    audit(tid, from, 'ticket.create', `#${n.number} ${subject}`, 'email');
    return { ok: true, ticket: n.number, created: true };
  });

  // ---------- settings ----------
  route('GET', '/api/platform/email', ({ req }) => {
    const user = requireUser(req);
    if (!canManage(user)) throw new HttpError(403, 'provider admins only');
    return {
      configured: configured(), tokenSet: !!token(), from: get(S.from), inboundAddress: get(S.inbound),
      inboundUrl: `${cfg.publicUrl || ''}/api/email/inbound/${get(S.secret)}`, lastError: get(S.lastError) || null, contactsOnly: contactsOnly(),
    };
  });
  route('PUT', '/api/platform/email', ({ req, body }) => {
    const user = requireUser(req);
    if (!canManage(user)) throw new HttpError(403, 'provider admins only');
    if (body.from !== undefined) {
      const addr = String(body.from).trim();
      if (addr && !isEmail(addr.replace(/^.*</, '').replace(/>$/, ''))) throw bad('the From address must be an email address, e.g. "SBS Support <support@sbsva.com>"');
      put(S.from, addr.slice(0, 200));
    }
    if (body.inboundAddress !== undefined) {
      const a = String(body.inboundAddress).trim();
      if (a && !isEmail(a)) throw bad('the inbound address must be an email address');
      put(S.inbound, a);
    }
    if (body.contactsOnly !== undefined) put(S.contactsOnly, body.contactsOnly ? '1' : '0');
    if (typeof body.token === 'string' && body.token.trim()) put(S.token, secrets.seal(body.token.trim()));
    if (body.clearToken) put(S.token, null);
    audit(providerId() || db.get('SELECT tenant_id FROM memberships WHERE user_id = ?', user.id)?.tenant_id, user.email, 'email.settings', get(S.from), { inbound: get(S.inbound) });
    return { ok: true, configured: configured() };
  });
  route('POST', '/api/platform/email/test', async ({ req, body }) => {
    const user = requireUser(req);
    if (!canManage(user)) throw new HttpError(403, 'provider admins only');
    if (!configured()) throw bad('enter the Postmark server token and the From address first');
    const to = String(body.to || user.email);
    const ok = await send({ to, subject: 'SBS Beacon: test email', text: 'Ticket email is working.' });
    if (!ok) throw new HttpError(502, get(S.lastError) || 'sending failed');
    return { ok: true, to };
  });

  route('GET', '/api/platform/email/templates', ({ req }) => {
    const user = requireUser(req);
    if (!canManage(user)) throw new HttpError(403, 'only a System Administrator can change email templates');
    return { templates: templates(), defaults: TPL_DEFAULTS, vars: TPL_VARS, hasOwnLogo: !!(providerId() && db.get('SELECT 1 FROM tenant_logos WHERE tenant_id = ?', providerId())), configured: configured() };
  });
  function readTemplates(b) {
    const cur = templates();
    const out = { ...cur };
    for (const k of TPL_KINDS) {
      if (!b[k]) continue;
      const subject = String(b[k].subject ?? cur[k].subject).trim().slice(0, 200);
      const body = String(b[k].body ?? cur[k].body).slice(0, 8000);
      if (!subject) throw bad('every email needs a subject');
      if (!body.trim()) throw bad('every email needs some text');
      out[k] = { subject, body };
    }
    if (b.signature !== undefined) out.signature = String(b.signature).slice(0, 2000);
    if (b.logo !== undefined) out.logo = !!b.logo;
    return out;
  }
  route('PUT', '/api/platform/email/templates', ({ req, body }) => {
    const user = requireUser(req);
    if (!canManage(user)) throw new HttpError(403, 'only a System Administrator can change email templates');
    const v = body.reset ? TPL_DEFAULTS : readTemplates(body);
    put(TPL_KEY, JSON.stringify(v));
    audit(providerId() || '', user.email, 'email.templates', body.reset ? 'reset to the defaults' : 'changed');
    return { templates: templates() };
  });
  // What one email looks like with sample ticket details (unsaved changes included).
  route('POST', '/api/platform/email/templates/preview', async ({ req, body }) => {
    const user = requireUser(req);
    if (!canManage(user)) throw new HttpError(403, 'only a System Administrator can change email templates');
    const kind = TPL_KINDS.includes(body.kind) ? body.kind : 'created';
    const tpl = readTemplates(body.templates || {});
    const sample = { number: 1042, subject: 'Printer will not print', tenant_id: providerId() || '' };
    const vars = { number: 1042, subject: 'Printer will not print', requester: 'Jane Smith', requester_first: 'Jane', customer: 'Trinity Steel Erection',
      technician: user.name || 'Scott Garner', message: kind === 'resolved' ? '' : 'The printer in the front office shows a paper jam light.', link: base() ? `${base()}/#/t/…/tickets` : '' };
    const m = compose(kind, vars, sample, tpl);
    if (body.send) {
      if (!configured()) throw bad('ticket email is not set up yet (Postmark token and From address)');
      const ok = await send({ to: user.email, subject: `(test) ${m.subject}`, text: m.text, html: m.html, attachments: m.attachments });
      if (!ok) throw new HttpError(502, get(S.lastError) || 'sending failed');
      return { sent: user.email };
    }
    const l = m.html ? logoFile() : null;
    return { subject: m.subject, text: m.text, html: m.html ? m.html.replace('cid:logo', l ? `data:${l.type};base64,${l.data.toString('base64')}` : '') : null };
  });
  // A customer's email domains: requests from these domains open tickets for that customer.
  route('GET', '/api/t/:tid/email-domains', ({ req, p }) => {
    const user = requireUser(req);
    if (!canManage(user)) throw new HttpError(403, 'provider admins only');
    return { domains: db.all('SELECT domain FROM customer_email_domains WHERE tenant_id = ? ORDER BY domain', p.tid).map((r) => r.domain) };
  });
  route('PUT', '/api/t/:tid/email-domains', ({ req, p, body }) => {
    const user = requireUser(req);
    if (!canManage(user)) throw new HttpError(403, 'provider admins only');
    if (!db.get('SELECT 1 FROM tenants WHERE id = ?', p.tid)) throw new HttpError(404, 'organization not found');
    const list = [...new Set((Array.isArray(body.domains) ? body.domains : String(body.domains || '').split(/[\s,]+/))
      .map((d) => String(d).trim().toLowerCase().replace(/^@/, '')).filter(Boolean))];
    for (const d of list) if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(d)) throw bad(`"${d}" is not a domain like acme.com`);
    const taken = list.map((d) => db.get('SELECT t.name FROM customer_email_domains c JOIN tenants t ON t.id = c.tenant_id WHERE c.domain = ? AND c.tenant_id != ?', d, p.tid)).find(Boolean);
    if (taken) throw bad(`one of those domains already belongs to ${taken.name}`);
    db.tx(() => {
      db.run('DELETE FROM customer_email_domains WHERE tenant_id = ?', p.tid);
      for (const d of list) db.run('INSERT INTO customer_email_domains (domain, tenant_id) VALUES (?,?)', d, p.tid);
    });
    audit(p.tid, user.email, 'email.domains', list.join(', ') || '(none)');
    return { domains: list };
  });

  // A forwarded alert: a short note, a colored severity bar, a table of details, the signature; logo when it's on.
  function alertEmail({ intro, note, severity, headline, rows, signature }) {
    const tpl = templates();
    const sig = signature || tpl.signature || '';
    const crit = severity === 'critical';
    const text = [intro, note, `${crit ? 'CRITICAL' : 'WARNING'}: ${headline}`, rows.map(([k, v]) => `${k}: ${v}`).join('\n'), sig].filter(Boolean).join('\n\n');
    const logo = tpl.logo ? logoFile() : null;
    const para = (x) => esc(x).replace(/\n/g, '<br>');
    const color = crit ? '#b91c1c' : '#b45309', soft = crit ? '#fef2f2' : '#fffbeb';
    const html = `<!doctype html><html><body style="margin:0;padding:24px;background:#f5f7fa;font-family:Segoe UI,Arial,sans-serif;color:#1f2937;font-size:15px;line-height:1.5">
<div style="max-width:620px;margin:0 auto;background:#fff;border:1px solid #e5e7eb;border-radius:10px;padding:24px">
${logo ? '<img src="cid:logo" alt="" style="max-height:56px;max-width:220px;margin-bottom:18px">' : ''}
<div style="color:#4b5563">${para(intro)}</div>
${note ? `<div style="margin-top:12px;padding:10px 14px;background:#f3f4f6;border-radius:8px">${para(note)}</div>` : ''}
<div style="margin-top:18px;border-left:4px solid ${color};background:${soft};border-radius:6px;padding:12px 14px">
<div style="font-size:12px;font-weight:700;letter-spacing:.06em;color:${color}">${crit ? 'CRITICAL' : 'WARNING'}</div>
<div style="font-size:17px;font-weight:600;margin-top:2px">${esc(headline)}</div></div>
<table style="margin-top:14px;border-collapse:collapse;width:100%;font-size:14px">${rows.map(([k, v]) => `<tr><td style="padding:6px 0;color:#6b7280;width:110px;vertical-align:top">${esc(k)}</td><td style="padding:6px 0">${esc(v)}</td></tr>`).join('')}</table>
${sig ? `<div style="margin-top:20px;padding-top:12px;border-top:1px solid #e5e7eb;color:#374151">${para(sig)}</div>` : ''}
</div></body></html>`;
    const attachments = logo ? [{ Name: 'logo', Content: logo.data.toString('base64'), ContentType: logo.type, ContentID: 'cid:logo' }] : undefined;
    return { text, html, attachments, previewHtml: html.replace('cid:logo', logo ? `data:${logo.type};base64,${logo.data.toString('base64')}` : '') };
  }

  // ---------- your own templates (sent by ticket automation rules) ----------
  const ctplPub = (r) => ({ id: r.id, name: r.name, subject: r.subject, body: r.body, toCustomer: !!r.to_customer, updatedAt: r.updated_at });
  const ctplList = () => db.all('SELECT * FROM email_custom_templates ORDER BY name COLLATE NOCASE').map(ctplPub);
  if (!db.get('SELECT 1 FROM email_custom_templates LIMIT 1') && !db.get("SELECT 1 FROM platform_settings WHERE key = 'email_ctpl_seeded'")) {
    db.run('INSERT INTO email_custom_templates (id, name, subject, body, to_customer, created_at, updated_at) VALUES (?,?,?,?,1,?,?)', U.id('etp'), "We're closed today",
      'Re: [#{number}] {subject}', 'Hello {requester_first},\n\nThanks for your request (ticket #{number}). Our office is closed today; we will get back to you on our next business day.\n\nIf this is an emergency, please call us.', U.now(), U.now());
    put('email_ctpl_seeded', '1');
  }
  const readCtpl = (b, cur) => {
    const name = String(b.name ?? cur?.name ?? '').trim().slice(0, 80), subject = String(b.subject ?? cur?.subject ?? '').replace(/[\r\n]+/g, ' ').trim().slice(0, 200);
    const body = String(b.body ?? cur?.body ?? '').slice(0, 10000);
    if (!name) throw bad('give the template a name');
    if (!subject) throw bad('write a subject');
    if (!body.trim()) throw bad('write the message');
    return { name, subject, body, toCustomer: b.toCustomer === undefined ? (cur ? cur.toCustomer : true) : !!b.toCustomer };
  };
  route('GET', '/api/email/custom-templates', ({ req }) => {
    const u = requireUser(req);
    if (!u.is_superadmin && !providerRole(u)) throw new HttpError(403, 'technicians only');
    return { templates: ctplList(), vars: TPL_VARS, canEdit: canManage({ sysadmin: u.is_superadmin || deps.isSysAdmin?.(u) }), configured: configured() };
  });
  const requireCtplAdmin = (req) => { const u = requireUser(req); if (!u.is_superadmin && !deps.isSysAdmin?.(u)) throw new HttpError(403, 'only a System Administrator changes email templates'); return u; };
  route('POST', '/api/email/custom-templates', ({ req, body }) => {
    const u = requireCtplAdmin(req);
    const v = readCtpl(body || {});
    const id = U.id('etp');
    db.run('INSERT INTO email_custom_templates (id, name, subject, body, to_customer, created_at, updated_at) VALUES (?,?,?,?,?,?,?)', id, v.name, v.subject, v.body, v.toCustomer ? 1 : 0, U.now(), U.now());
    audit(providerId() || '', u.email, 'email.template', v.name, 'created');
    return ctplPub(db.get('SELECT * FROM email_custom_templates WHERE id = ?', id));
  });
  route('PATCH', '/api/email/custom-templates/:id', ({ req, p, body }) => {
    const u = requireCtplAdmin(req);
    const cur = db.get('SELECT * FROM email_custom_templates WHERE id = ?', p.id);
    if (!cur) throw new HttpError(404, 'template not found');
    const v = readCtpl(body || {}, ctplPub(cur));
    db.run('UPDATE email_custom_templates SET name = ?, subject = ?, body = ?, to_customer = ?, updated_at = ? WHERE id = ?', v.name, v.subject, v.body, v.toCustomer ? 1 : 0, U.now(), p.id);
    audit(providerId() || '', u.email, 'email.template', v.name, 'changed');
    return ctplPub(db.get('SELECT * FROM email_custom_templates WHERE id = ?', p.id));
  });
  route('DELETE', '/api/email/custom-templates/:id', ({ req, p }) => {
    const u = requireCtplAdmin(req);
    const cur = db.get('SELECT * FROM email_custom_templates WHERE id = ?', p.id);
    if (!cur) throw new HttpError(404, 'template not found');
    if (db.get('SELECT 1 FROM ticket_rules WHERE actions LIKE ?', `%${p.id}%`)) throw bad('a ticket automation rule sends this template: change the rule first');
    db.run('DELETE FROM email_custom_templates WHERE id = ?', p.id);
    audit(providerId() || '', u.email, 'email.template', cur.name, 'deleted');
    return { ok: true };
  });
  // A ticket rule sends one of these to someone; returns false when email is off or the template is gone.
  function ruleMail(ticketId, templateId, to) {
    const t = db.get('SELECT * FROM tickets WHERE id = ?', ticketId);
    const x = db.get('SELECT * FROM email_custom_templates WHERE id = ?', templateId);
    if (!t || !x || !configured() || !isEmail(to)) return false;
    const last = db.get('SELECT body FROM ticket_comments WHERE ticket_id = ? AND internal = 0 ORDER BY created_at DESC LIMIT 1', t.id);
    const tpl = { ...templates(), custom: { subject: x.subject, body: x.body } };
    const m = compose(x.to_customer ? 'custom' : 'toTech', varsFor(t, { message: last?.body || '' }), t, x.to_customer ? tpl : { ...tpl, toTech: { subject: x.subject, body: x.body } });
    send({ to, number: t.number, ...m });
    return true;
  }
  // Forward: the ticket and its public conversation to an address.
  function forward(ticketId, to) {
    const t = db.get('SELECT t.*, n.name AS customer FROM tickets t JOIN tenants n ON n.id = t.tenant_id WHERE t.id = ?', ticketId);
    if (!t || !configured() || !isEmail(to)) return false;
    const conv = db.all('SELECT author_name, author_email, body, created_at FROM ticket_comments WHERE ticket_id = ? AND internal = 0 ORDER BY created_at', t.id)
      .map((c) => `--- ${c.author_name || c.author_email || 'Someone'} · ${new Date(c.created_at).toUTCString()}\n${c.body}`).join('\n\n');
    send({ to, number: t.number, subject: `Fwd: [#${t.number}] ${t.subject}`,
      text: `Ticket #${t.number}: ${t.subject}\nCustomer: ${t.customer}\nRequester: ${[t.requester_name, t.requester_email].filter(Boolean).join(' ') || '—'}\nPriority: ${t.priority} · Status: ${t.status}\n\n${conv}${footer(t, true)}` });
    return true;
  }

  return { send, configured, compose, templates, alertEmail, ruleMail, forward };
}

module.exports = { install };
