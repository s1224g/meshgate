'use strict';
const crypto = require('node:crypto');

const now = () => Date.now();
const id = (prefix) => `${prefix}_${crypto.randomBytes(9).toString('base64url')}`;
const token = (prefix, bytes = 24) => `${prefix}-${crypto.randomBytes(bytes).toString('base64url')}`;
const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');

function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const key = crypto.scryptSync(pw, salt, 32, { N: 16384, r: 8, p: 1 });
  return `scrypt$${salt.toString('base64')}$${key.toString('base64')}`;
}

function verifyPassword(pw, stored) {
  const [alg, s, k] = String(stored).split('$');
  if (alg !== 'scrypt') return false;
  const key = crypto.scryptSync(pw, Buffer.from(s, 'base64'), 32, { N: 16384, r: 8, p: 1 });
  const want = Buffer.from(k, 'base64');
  return want.length === key.length && crypto.timingSafeEqual(want, key);
}

// WireGuard (Curve25519) key pair in WireGuard's base64 format.
function wgKeypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  const pub = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url').toString('base64');
  const priv = Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url').toString('base64');
  return { publicKey: pub, privateKey: priv };
}

const isWgKey = (k) => typeof k === 'string' && /^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$/.test(k);

function slugify(s) {
  return String(s).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'org';
}

function hostLabel(s) {
  return String(s || 'device').toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 63) || 'device';
}

module.exports = { now, id, token, sha256, hashPassword, verifyPassword, wgKeypair, isWgKey, slugify, hostLabel };
