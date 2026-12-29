'use strict';
/*
 * A customer's Attachments: files uploaded for the customer (pictures, PDFs, Word, Excel, anything up to
 * 25 MB), plus a read-only list of the files already attached elsewhere for them (tickets, IT
 * documentation, the customer's knowledge base). Technicians only.
 */
const MAX_FILE = 25 * 1024 * 1024;
const MAX_FILES = 1000;
const IMAGE = /^image\/(png|jpeg|gif|webp|bmp)$/; // shown inline; never SVG (it can carry script)

// The real type from the first bytes (whether a picture may be shown inline depends on this, not the browser's word).
function sniff(data) {
  if (data[0] === 0x89 && data[1] === 0x50) return 'image/png';
  if (data[0] === 0xff && data[1] === 0xd8) return 'image/jpeg';
  const h4 = data.slice(0, 4).toString('latin1');
  if (h4 === 'GIF8') return 'image/gif';
  if (h4 === 'RIFF' && data.slice(8, 12).toString('latin1') === 'WEBP') return 'image/webp';
  if (data[0] === 0x42 && data[1] === 0x4d) return 'image/bmp';
  if (h4 === '%PDF') return 'application/pdf';
  return '';
}

function install(deps) {
  const { route, db, requireUser, providerRole, HttpError, bad, audit, U } = deps;
  const tech = (req) => {
    const u = requireUser(req);
    if (!u.is_superadmin && !providerRole(u)) throw new HttpError(403, 'only technicians see attachments');
    return u;
  };
  const tenant = (tid) => {
    const t = db.get('SELECT id, name FROM tenants WHERE id = ?', tid);
    if (!t) throw new HttpError(404, 'customer not found');
    return t;
  };
  const pub = (f) => ({ id: f.id, name: f.name, type: f.type, size: f.size, image: IMAGE.test(f.type), note: f.note, by: f.uploaded_by, at: f.created_at });

  route('GET', '/api/t/:tid/files', ({ req, p }) => {
    tech(req);
    const t = tenant(p.tid);
    const files = db.all('SELECT id, name, type, size, note, uploaded_by, created_at FROM customer_files WHERE tenant_id = ? ORDER BY created_at DESC', t.id).map(pub);
    // Already attached elsewhere for this customer.
    const other = (rows, from, link) => rows.map((r) => ({ id: r.id, name: r.name, type: r.type, size: r.size, image: IMAGE.test(r.type), by: r.uploaded_by, at: r.created_at, from, where: r.where_, link: link(r) }));
    const elsewhere = [
      ...other(db.all(`SELECT f.id, f.name, f.type, f.size, f.uploaded_by, f.created_at, f.internal, t.id AS parent, '#' || t.number || ' ' || t.subject AS where_
        FROM ticket_files f JOIN tickets t ON t.id = f.ticket_id WHERE t.tenant_id = ?`, t.id), 'ticket', (r) => ({ ticket: r.parent, url: `/api/tickets/${r.parent}/files/${r.id}` })),
      ...other(db.all(`SELECT f.id, f.name, f.type, f.size, f.uploaded_by, f.created_at, d.id AS parent, d.name AS where_
        FROM doc_files f JOIN doc_items d ON d.id = f.item_id WHERE d.tenant_id = ?`, t.id), 'documentation', (r) => ({ href: `#/t/${t.id}/docs/${r.parent}`, url: `/api/docs/files/${r.id}` })),
      ...other(db.all(`SELECT f.id, f.name, f.type, f.size, f.uploaded_by, f.created_at, a.id AS parent, a.title AS where_
        FROM kb_files f JOIN kb_articles a ON a.id = f.article_id WHERE a.tenant_id = ?`, t.id), 'knowledge base', (r) => ({ kb: r.parent, url: `/api/kb/files/${r.id}` })),
    ].sort((a, b) => b.at - a.at);
    return { files, elsewhere };
  });

  route('POST', '/api/t/:tid/files', ({ req, p, body }) => {
    const u = tech(req);
    const t = tenant(p.tid);
    const name = String(body.name || '').slice(0, 200).replace(/[\\/:*?"<>|\x00-\x1f]/g, '_').trim() || 'file';
    const data = Buffer.from(String(body.data || ''), 'base64');
    if (!data.length) throw bad('the file is empty');
    if (data.length > MAX_FILE) throw new HttpError(413, 'files can be up to 25 MB');
    if (db.get('SELECT COUNT(*) AS c FROM customer_files WHERE tenant_id = ?', t.id).c >= MAX_FILES) throw bad(`a customer holds up to ${MAX_FILES} attachments`);
    const s = sniff(data);
    const type = s || (IMAGE.test(String(body.type)) ? 'application/octet-stream' : String(body.type || '').slice(0, 100));
    const id = U.id('cfl');
    db.run('INSERT INTO customer_files (id, tenant_id, name, type, size, data, note, uploaded_by, created_at) VALUES (?,?,?,?,?,?,?,?,?)',
      id, t.id, name, type, data.length, data, String(body.note || '').slice(0, 300), u.name || u.email, U.now());
    audit(t.id, u.email, 'files.upload', name, `${Math.round(data.length / 1024)} KB`);
    return pub(db.get('SELECT id, name, type, size, note, uploaded_by, created_at FROM customer_files WHERE id = ?', id));
  }, { maxBody: 36 * 1024 * 1024 });

  route('GET', '/api/t/:tid/files/:fid', ({ req, res, p, url }) => {
    tech(req);
    const f = db.get('SELECT * FROM customer_files WHERE id = ? AND tenant_id = ?', p.fid, p.tid);
    if (!f) throw new HttpError(404, 'file not found');
    const inline = url.searchParams.get('inline') === '1' && IMAGE.test(f.type);
    const safe = f.name.replace(/[^\x20-\x7e]/g, '_').replace(/"/g, '');
    res.writeHead(200, {
      'content-type': inline ? f.type : 'application/octet-stream', 'content-length': f.size, 'x-content-type-options': 'nosniff', 'cache-control': 'private, max-age=3600',
      'content-disposition': `${inline ? 'inline' : 'attachment'}; filename="${safe}"; filename*=UTF-8''${encodeURIComponent(f.name)}`,
      ...(inline ? { 'content-security-policy': "default-src 'none'; sandbox" } : {}),
    });
    res.end(Buffer.from(f.data));
    return undefined;
  });

  route('PATCH', '/api/t/:tid/files/:fid', ({ req, p, body }) => {
    const u = tech(req);
    const f = db.get('SELECT id, name FROM customer_files WHERE id = ? AND tenant_id = ?', p.fid, p.tid);
    if (!f) throw new HttpError(404, 'file not found');
    const name = body.name !== undefined ? String(body.name).slice(0, 200).replace(/[\\/:*?"<>|\x00-\x1f]/g, '_').trim() : f.name;
    if (!name) throw bad('give the file a name');
    db.run('UPDATE customer_files SET name = ?, note = COALESCE(?, note) WHERE id = ?', name, body.note !== undefined ? String(body.note).slice(0, 300) : null, f.id);
    audit(p.tid, u.email, 'files.rename', f.name, name);
    return pub(db.get('SELECT id, name, type, size, note, uploaded_by, created_at FROM customer_files WHERE id = ?', f.id));
  });

  route('DELETE', '/api/t/:tid/files/:fid', ({ req, p }) => {
    const u = tech(req);
    const f = db.get('SELECT id, name FROM customer_files WHERE id = ? AND tenant_id = ?', p.fid, p.tid);
    if (!f) throw new HttpError(404, 'file not found');
    db.run('DELETE FROM customer_files WHERE id = ?', f.id);
    audit(p.tid, u.email, 'files.delete', f.name);
    return { ok: true };
  });
}

module.exports = { install, sniff };
