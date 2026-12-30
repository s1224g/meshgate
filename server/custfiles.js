'use strict';
/*
 * A customer's Attachments: files uploaded for the customer (pictures, PDFs, Word, Excel, anything up to
 * 25 MB), in folders if you like ("Server Room Photos"; folders can hold folders). Technicians only.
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
  const pub = (f) => ({ id: f.id, name: f.name, type: f.type, size: f.size, image: IMAGE.test(f.type), note: f.note, by: f.uploaded_by, at: f.created_at, folderId: f.folder_id || null });
  const FILE_SQL = 'SELECT f.id, f.name, f.type, f.size, f.note, f.uploaded_by, f.created_at, i.folder_id FROM customer_files f LEFT JOIN customer_file_in i ON i.file_id = f.id';
  const folderName = (v) => String(v || '').slice(0, 100).replace(/[\\/:*?"<>|\x00-\x1f]/g, '_').trim();
  const folder = (tid, id) => { const f = id ? db.get('SELECT * FROM customer_file_folders WHERE id = ? AND tenant_id = ?', String(id), tid) : null; if (id && !f) throw bad('that folder is gone'); return f; };
  const putIn = (fileId, folderId) => { db.run('DELETE FROM customer_file_in WHERE file_id = ?', fileId); if (folderId) db.run('INSERT INTO customer_file_in (file_id, folder_id) VALUES (?,?)', fileId, folderId); };

  route('GET', '/api/t/:tid/files', ({ req, p }) => {
    tech(req);
    const t = tenant(p.tid);
    const files = db.all(`${FILE_SQL} WHERE f.tenant_id = ? ORDER BY f.created_at DESC`, t.id).map(pub);
    const folders = db.all('SELECT id, parent_id, name, created_by, created_at FROM customer_file_folders WHERE tenant_id = ? ORDER BY name COLLATE NOCASE', t.id)
      .map((f) => ({ id: f.id, parentId: f.parent_id || null, name: f.name, by: f.created_by, at: f.created_at }));
    return { files, folders };
  });

  // Folders
  route('POST', '/api/t/:tid/files/folders', ({ req, p, body }) => {
    const u = tech(req);
    const t = tenant(p.tid);
    const name = folderName(body.name);
    if (!name) throw bad('give the folder a name, e.g. Server Room Photos');
    const parent = folder(t.id, body.parentId);
    if (db.get('SELECT 1 FROM customer_file_folders WHERE tenant_id = ? AND parent_id IS ? AND name = ? COLLATE NOCASE', t.id, parent?.id || null, name)) throw bad(`there is already a folder named ${name} here`);
    const id = U.id('cff');
    db.run('INSERT INTO customer_file_folders (id, tenant_id, parent_id, name, created_by, created_at) VALUES (?,?,?,?,?,?)', id, t.id, parent?.id || null, name, u.name || u.email, U.now());
    audit(t.id, u.email, 'files.folder', name, 'created');
    return { id, parentId: parent?.id || null, name };
  });
  route('PATCH', '/api/t/:tid/files/folders/:id', ({ req, p, body }) => {
    const u = tech(req);
    const f = folder(p.tid, p.id);
    const name = body.name !== undefined ? folderName(body.name) : f.name;
    if (!name) throw bad('give the folder a name');
    let parent = f.parent_id;
    if (body.parentId !== undefined) {
      parent = body.parentId ? folder(p.tid, body.parentId).id : null;
      for (let x = parent; x; x = db.get('SELECT parent_id FROM customer_file_folders WHERE id = ?', x)?.parent_id) if (x === f.id) throw bad('a folder can\'t go inside itself');
    }
    db.run('UPDATE customer_file_folders SET name = ?, parent_id = ? WHERE id = ?', name, parent, f.id);
    audit(p.tid, u.email, 'files.folder', f.name, name !== f.name ? `renamed to ${name}` : 'moved');
    return { id: f.id, parentId: parent, name };
  });
  route('DELETE', '/api/t/:tid/files/folders/:id', ({ req, p }) => {
    const u = tech(req);
    const f = folder(p.tid, p.id);
    if (db.get('SELECT 1 FROM customer_file_in WHERE folder_id = ?', f.id) || db.get('SELECT 1 FROM customer_file_folders WHERE parent_id = ?', f.id)) throw bad(`${f.name} isn't empty: move or delete what's in it first`);
    db.run('DELETE FROM customer_file_folders WHERE id = ?', f.id);
    audit(p.tid, u.email, 'files.folder', f.name, 'deleted');
    return { ok: true };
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
    const into = folder(t.id, body.folderId);
    const id = U.id('cfl');
    db.run('INSERT INTO customer_files (id, tenant_id, name, type, size, data, note, uploaded_by, created_at) VALUES (?,?,?,?,?,?,?,?,?)',
      id, t.id, name, type, data.length, data, String(body.note || '').slice(0, 300), u.name || u.email, U.now());
    if (into) putIn(id, into.id);
    audit(t.id, u.email, 'files.upload', into ? `${into.name}/${name}` : name, `${Math.round(data.length / 1024)} KB`);
    return pub(db.get(`${FILE_SQL} WHERE f.id = ?`, id));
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
    if (body.folderId !== undefined) putIn(f.id, folder(p.tid, body.folderId)?.id || null);
    audit(p.tid, u.email, 'files.rename', f.name, name);
    return pub(db.get(`${FILE_SQL} WHERE f.id = ?`, f.id));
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
