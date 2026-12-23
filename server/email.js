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
  const base = () => cfg.publicUrl || '';
  const isEmail = (e) => /^[^\s@<>]{1,64}@[^\s@<>]{1,190}\.[^\s@<>]{2,}$/.test(String(e || ''));
  const sig = (n) => crypto.createHmac('sha256', get(S.secret)).update(`ticket:${n}`).digest('hex').slice(0, 10);

  function canManage(user) { return user.is_superadmin || (providerId() ? !!providerRole(user) : false); }

  // ---------- sending ----------
  function replyTo(number) {
    const inbound = get(S.inbound);
    if (!inbound || !inbound.includes('@')) return get(S.from);
    const [local, domain] = inbound.split('@');
    return `${local}+t${number}.${sig(number)}@${domain}`;
  }
  async function send({ to, subject, text, number }) {
    if (!configured() || !isEmail(to)) return false;
    const from = get(S.from);
    if (to.toLowerCase() === from.toLowerCase().replace(/^.*</, '').replace(/>$/, '')) return false; // never mail ourselves
    try {
      const res = await fetch(`${api}/email`, {
        method: 'POST',
        headers: { accept: 'application/json', 'content-type': 'application/json', 'X-Postmark-Server-Token': token() },
        body: JSON.stringify({ From: from, To: to, Subject: subject, TextBody: text, ReplyTo: number ? replyTo(number) : undefined, MessageStream: 'outbound',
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
  const footer = (t) => `\n\n---\nTicket #${t.number}: ${t.subject}\nReply to this email to add to the ticket.${base() ? `\nOr open it: ${base()}/#/t/${t.tenant_id}/tickets` : ''}`;

  bus.on('ticket:event', (e) => {
    if (!configured()) return;
    const t = db.get('SELECT * FROM tickets WHERE id = ?', e.ticketId);
    if (!t) return;
    const subject = `[#${t.number}] ${t.subject}`;
    if (e.type === 'created' && t.source !== 'alert' && t.requester_email) {
      const first = db.get('SELECT * FROM ticket_comments WHERE ticket_id = ? ORDER BY created_at LIMIT 1', t.id);
      send({ to: t.requester_email, number: t.number, subject,
        text: `Hello${t.requester_name ? ` ${t.requester_name}` : ''},\n\nWe received your request and opened ticket #${t.number}. A technician will be in touch.${first ? `\n\nYou wrote:\n${first.body}` : ''}${footer(t)}` });
    }
    if (e.type === 'comment' && !e.internal) {
      const c = db.get('SELECT * FROM ticket_comments WHERE id = ?', e.commentId);
      if (!c) return;
      if (e.byTech && t.requester_email && t.requester_email.toLowerCase() !== c.author_email.toLowerCase()) {
        send({ to: t.requester_email, number: t.number, subject: `Re: ${subject}`, text: `${c.author_name || 'Your technician'} wrote:\n\n${c.body}${footer(t)}` });
      }
      if (!e.byTech && t.assignee_id) {
        const a = db.get('SELECT email FROM users WHERE id = ?', t.assignee_id);
        if (a && a.email.toLowerCase() !== c.author_email.toLowerCase()) {
          send({ to: a.email, number: t.number, subject: `Re: ${subject}`, text: `${c.author_name || c.author_email} replied on ticket #${t.number}:\n\n${c.body}${footer(t)}` });
        }
      }
    }
    if (e.type === 'resolved' && t.requester_email) {
      send({ to: t.requester_email, number: t.number, subject: `Resolved: ${subject}`, text: `Ticket #${t.number} is resolved. If something is still not right, just reply to this email and it reopens.${footer(t)}` });
    }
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
      inboundUrl: `${base() || ''}/api/email/inbound/${get(S.secret)}`, lastError: get(S.lastError) || null, contactsOnly: contactsOnly(),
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
    const ok = await send({ to, subject: 'SBS Command Center: test email', text: 'Ticket email is working.' });
    if (!ok) throw new HttpError(502, get(S.lastError) || 'sending failed');
    return { ok: true, to };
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

  return { send, configured };
}

module.exports = { install };
