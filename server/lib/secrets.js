'use strict';
// Encrypts saved remote-desktop passwords (AES-256-GCM).
// Key: MESHGATE_SECRET_KEY, or a random key kept in <db dir>/secret.key (mode 600).
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

function loadKey(dbPath) {
  if (process.env.MESHGATE_SECRET_KEY) return crypto.createHash('sha256').update(process.env.MESHGATE_SECRET_KEY).digest();
  if (dbPath === ':memory:') return crypto.randomBytes(32);
  const file = path.join(path.dirname(path.resolve(dbPath)), 'secret.key');
  try { return Buffer.from(fs.readFileSync(file, 'utf8').trim(), 'base64'); } catch { /* create */ }
  const key = crypto.randomBytes(32);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, key.toString('base64'), { mode: 0o600, flag: 'wx' });
  return key;
}

function box(key) {
  return {
    seal(plain) {
      if (plain == null || plain === '') return null;
      const iv = crypto.randomBytes(12);
      const c = crypto.createCipheriv('aes-256-gcm', key, iv);
      const ct = Buffer.concat([c.update(String(plain), 'utf8'), c.final()]);
      return ['v1', iv.toString('base64'), c.getAuthTag().toString('base64'), ct.toString('base64')].join(':');
    },
    open(blob) {
      if (!blob) return '';
      const [v, iv, tag, ct] = String(blob).split(':');
      if (v !== 'v1') throw new Error('unknown secret format');
      const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64'));
      d.setAuthTag(Buffer.from(tag, 'base64'));
      return Buffer.concat([d.update(Buffer.from(ct, 'base64')), d.final()]).toString('utf8');
    },
  };
}

module.exports = { loadKey, box };
