'use strict';
/*
 * Knowledge base: articles for the whole provider (global) or for one customer, with attachments
 * (pictures, PDFs, spreadsheets, anything up to 25 MB).
 *
 * Technicians (the provider's admins and the platform admin) read and write everything. An article
 * marked "customer" is also readable by that customer's users (a global "customer" article by every
 * customer's users); "internal" articles are for technicians only.
 */
const MAX_FILE = 25 * 1024 * 1024;
const MAX_FILES = 50;
const IMAGE = /^image\/(png|jpeg|gif|webp|bmp)$/; // shown inline; never SVG (it can carry script)

function install(deps) {
  const { route, db, requireUser, roleIn, providerId, providerRole, HttpError, bad, audit, U } = deps;
  const str = (v, n) => String(v ?? '').slice(0, n);
  const isTech = (u) => !!u.is_superadmin || !!providerRole(u);
  const who = (u) => u.name || u.email;
  // The organizations whose shared articles this (non-technician) person may read.
  const memberOf = (u) => db.all('SELECT tenant_id FROM memberships WHERE user_id = ?', u.id).map((r) => r.tenant_id);

  function canRead(u, a) {
    if (isTech(u)) return true;
    if (a.visibility !== 'customer') return false;
    return a.tenant_id ? !!roleIn(u, a.tenant_id) : memberOf(u).some((t) => t !== providerId());
  }
  function getArticle(u, id) {
    const a = db.get('SELECT * FROM kb_articles WHERE id = ?', id);
    if (!a || !canRead(u, a)) throw new HttpError(404, 'article not found');
    return a;
  }
  const tenantName = (tid) => (tid ? db.get('SELECT name FROM tenants WHERE id = ?', tid)?.name || '' : '');
  const files = (id) => db.all('SELECT id, name, type, size, uploaded_by, created_at FROM kb_files WHERE article_id = ? ORDER BY created_at', id)
    .map((f) => ({ id: f.id, name: f.name, type: f.type, size: f.size, image: IMAGE.test(f.type), by: f.uploaded_by, at: f.created_at }));
  const snippet = (body) => String(body).replace(/!\[[^\]]*\]\([^)]*\)/g, '').replace(/\*\*|__|~~|[*`#>]/g, '').replace(/\[([^\]]*)\]\([^)]*\)/g, '$1').replace(/\s+/g, ' ').trim().replace(/^(.{180}).+$/, '$1…');
  // The three kinds: SBS only (technicians), Customer only (one customer's users), Everyone (every customer).
  const kindOf = (a) => (a.visibility !== 'customer' ? 'sbs' : a.tenant_id ? 'customer' : 'everyone');
  const publicArticle = (a, full) => ({
    id: a.id, kind: kindOf(a), title: a.title, tenantId: a.tenant_id, customer: tenantName(a.tenant_id), category: a.category, tags: a.tags ? a.tags.split(',').filter(Boolean) : [],
    visibility: a.visibility, createdBy: a.created_by, updatedBy: a.updated_by, createdAt: a.created_at, updatedAt: a.updated_at, views: a.views,
    // The list's 📎 count leaves out pictures that are shown in the article text.
    ...(full ? { body: a.body, files: files(a.id) } : { snippet: snippet(a.body), files: db.all('SELECT id FROM kb_files WHERE article_id = ?', a.id).filter((f) => !a.body.includes(`/api/kb/files/${f.id}?inline=1`)).length }),
  });

  // List and search. scope: all | global | <tenant id> (with ?include=global to add global articles).
  route('GET', '/api/kb', ({ req, url }) => {
    const u = requireUser(req);
    const q = url.searchParams, tech = isTech(u);
    const where = [], args = [];
    const scope = q.get('scope') || 'all';
    if (scope === 'global') where.push('a.tenant_id IS NULL');
    else if (scope !== 'all') {
      if (!tech && !roleIn(u, scope)) throw new HttpError(404, 'organization not found');
      where.push(q.get('include') === 'global' ? '(a.tenant_id = ? OR a.tenant_id IS NULL)' : 'a.tenant_id = ?'); args.push(scope);
    }
    if (!tech) {
      const mine = memberOf(u).filter((t) => t !== providerId());
      where.push(`a.visibility = 'customer' AND (a.tenant_id IS NULL OR a.tenant_id IN (${mine.map(() => '?').join(',') || "''"}))`); args.push(...mine);
    }
    if (q.get('category')) { where.push('a.category = ?'); args.push(q.get('category')); }
    const kind = q.get('kind');
    if (kind === 'sbs') where.push("a.visibility != 'customer'");
    else if (kind === 'customer') where.push("a.visibility = 'customer' AND a.tenant_id IS NOT NULL");
    else if (kind === 'everyone') where.push("a.visibility = 'customer' AND a.tenant_id IS NULL");
    const text = (q.get('q') || '').trim().toLowerCase();
    if (text) {
      for (const w of text.split(/\s+/).slice(0, 8)) {
        where.push("(lower(a.title) LIKE ? OR lower(a.body) LIKE ? OR lower(a.tags) LIKE ? OR lower(a.category) LIKE ? OR EXISTS (SELECT 1 FROM kb_files f WHERE f.article_id = a.id AND lower(f.name) LIKE ?))");
        const like = `%${w.replace(/[%_]/g, '')}%`;
        args.push(like, like, like, like, like);
      }
    }
    const rows = db.all(`SELECT a.* FROM kb_articles a ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY a.updated_at DESC LIMIT 500`, ...args);
    const cats = [...new Set(rows.map((a) => a.category).filter(Boolean))].sort((x, y) => x.localeCompare(y));
    return { articles: rows.map((a) => publicArticle(a)), categories: cats, canWrite: tech };
  });

  route('GET', '/api/kb/:id', ({ req, p }) => {
    const u = requireUser(req);
    const a = getArticle(u, p.id);
    // A read: each person counts at most once per 30 minutes (reloading or editing doesn't add up).
    const seen = db.get('SELECT at FROM kb_views WHERE article_id = ? AND user_id = ?', a.id, u.id);
    if (!seen || U.now() - seen.at > 30 * 60_000) {
      db.run('UPDATE kb_articles SET views = views + 1 WHERE id = ?', a.id);
      db.run('INSERT INTO kb_views (article_id, user_id, at) VALUES (?,?,?) ON CONFLICT (article_id, user_id) DO UPDATE SET at = excluded.at', a.id, u.id, U.now());
      a.views += 1;
    }
    return { ...publicArticle(a, true), canWrite: isTech(u) };
  });

  function readArticle(b, cur) {
    const title = str(b.title ?? cur?.title, 200).trim();
    if (!title) throw bad('give the article a title');
    let tenantId = b.tenantId !== undefined ? (b.tenantId || null) : cur ? cur.tenant_id : null;
    if (tenantId && !db.get('SELECT 1 FROM tenants WHERE id = ?', String(tenantId))) throw bad('unknown customer');
    if (tenantId) tenantId = String(tenantId);
    let visibility = (b.visibility ?? cur?.visibility ?? 'internal') === 'customer' ? 'customer' : 'internal';
    // Or one of the three kinds, which sets both who reads it and whether it belongs to a customer.
    if (b.kind !== undefined) {
      if (!['sbs', 'customer', 'everyone'].includes(b.kind)) throw bad('choose SBS only, Customer only or Everyone');
      if (b.kind === 'customer' && !tenantId) throw bad('choose the customer who can read it');
      if (b.kind === 'everyone') tenantId = null;
      visibility = b.kind === 'sbs' ? 'internal' : 'customer';
    }
    const tags = (Array.isArray(b.tags) ? b.tags : String(b.tags ?? cur?.tags ?? '').split(',')).map((t) => String(t).trim().slice(0, 40)).filter(Boolean).slice(0, 20);
    return { title, tenantId, visibility, body: str(b.body ?? cur?.body ?? '', 200_000), category: str(b.category ?? cur?.category ?? '', 60).trim(), tags: [...new Set(tags)].join(',') };
  }
  const requireTech = (req) => { const u = requireUser(req); if (!isTech(u)) throw new HttpError(403, 'only technicians edit the knowledge base'); return u; };

  route('POST', '/api/kb', ({ req, body }) => {
    const u = requireTech(req);
    const v = readArticle(body), id = U.id('kba'), now = U.now();
    db.run(`INSERT INTO kb_articles (id, tenant_id, title, body, category, tags, visibility, created_by, updated_by, created_at, updated_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?)`, id, v.tenantId, v.title, v.body, v.category, v.tags, v.visibility, who(u), who(u), now, now);
    audit(v.tenantId || providerId() || '', u.email, 'kb.create', v.title);
    return publicArticle(db.get('SELECT * FROM kb_articles WHERE id = ?', id), true);
  }, { maxBody: 400_000 });
  route('PATCH', '/api/kb/:id', ({ req, p, body }) => {
    const u = requireTech(req);
    const cur = getArticle(u, p.id);
    const v = readArticle(body, cur);
    db.run('UPDATE kb_articles SET tenant_id = ?, title = ?, body = ?, category = ?, tags = ?, visibility = ?, updated_by = ?, updated_at = ? WHERE id = ?',
      v.tenantId, v.title, v.body, v.category, v.tags, v.visibility, who(u), U.now(), cur.id);
    audit(v.tenantId || providerId() || '', u.email, 'kb.update', v.title);
    return publicArticle(db.get('SELECT * FROM kb_articles WHERE id = ?', cur.id), true);
  }, { maxBody: 400_000 });
  route('DELETE', '/api/kb/:id', ({ req, p }) => {
    const u = requireTech(req);
    const cur = getArticle(u, p.id);
    db.run('DELETE FROM kb_articles WHERE id = ?', cur.id);
    audit(cur.tenant_id || providerId() || '', u.email, 'kb.delete', cur.title);
    return { ok: true };
  });

  // ---------- attachments ----------
  route('POST', '/api/kb/:id/files', ({ req, p, body }) => {
    const u = requireTech(req);
    const a = getArticle(u, p.id);
    const name = str(body.name, 200).replace(/[\\/:*?"<>|\x00-\x1f]/g, '_').trim() || 'file';
    const data = Buffer.from(String(body.data || ''), 'base64');
    if (!data.length) throw bad('the file is empty');
    if (data.length > MAX_FILE) throw new HttpError(413, 'files can be up to 25 MB');
    if (db.get('SELECT COUNT(*) AS c FROM kb_files WHERE article_id = ?', a.id).c >= MAX_FILES) throw bad(`an article holds up to ${MAX_FILES} files`);
    // The type decides only whether a picture is shown inline: check the bytes, not what the browser said.
    const sniff = data[0] === 0x89 && data[1] === 0x50 ? 'image/png' : data[0] === 0xff && data[1] === 0xd8 ? 'image/jpeg' : data.slice(0, 4).toString('latin1') === 'GIF8' ? 'image/gif'
      : data.slice(0, 4).toString('latin1') === 'RIFF' && data.slice(8, 12).toString('latin1') === 'WEBP' ? 'image/webp' : data[0] === 0x42 && data[1] === 0x4d ? 'image/bmp' : '';
    const type = sniff || (IMAGE.test(String(body.type)) ? 'application/octet-stream' : str(body.type, 100));
    const id = U.id('kbf');
    db.run('INSERT INTO kb_files (id, article_id, name, type, size, data, uploaded_by, created_at) VALUES (?,?,?,?,?,?,?,?)', id, a.id, name, type, data.length, data, who(u), U.now());
    db.run('UPDATE kb_articles SET updated_at = ?, updated_by = ? WHERE id = ?', U.now(), who(u), a.id);
    return { id, name, type, size: data.length, image: IMAGE.test(type) };
  }, { maxBody: 36 * 1024 * 1024 });
  route('GET', '/api/kb/files/:fid', ({ req, res, p, url }) => {
    const u = requireUser(req);
    const f = db.get('SELECT * FROM kb_files WHERE id = ?', p.fid);
    if (!f) throw new HttpError(404, 'file not found');
    getArticle(u, f.article_id);
    const inline = url.searchParams.get('inline') === '1' && IMAGE.test(f.type);
    const safeName = f.name.replace(/[^\x20-\x7e]/g, '_').replace(/"/g, '');
    res.writeHead(200, {
      'content-type': inline ? f.type : 'application/octet-stream', 'content-length': f.size, 'x-content-type-options': 'nosniff', 'cache-control': 'private, max-age=3600',
      'content-disposition': `${inline ? 'inline' : 'attachment'}; filename="${safeName}"; filename*=UTF-8''${encodeURIComponent(f.name)}`,
      ...(inline ? { 'content-security-policy': "default-src 'none'; sandbox" } : {}),
    });
    res.end(Buffer.from(f.data));
    return undefined;
  });
  route('DELETE', '/api/kb/files/:fid', ({ req, p }) => {
    const u = requireTech(req);
    const f = db.get('SELECT id, article_id FROM kb_files WHERE id = ?', p.fid);
    if (!f) throw new HttpError(404, 'file not found');
    getArticle(u, f.article_id);
    db.run('DELETE FROM kb_files WHERE id = ?', f.id);
    return { ok: true };
  });
}

module.exports = { install };
