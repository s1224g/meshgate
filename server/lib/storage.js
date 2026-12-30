'use strict';
// Object storage for backups: S3-compatible services (Backblaze B2, Wasabi,
// Hetzner Object Storage, AWS…) or a local folder. No dependencies.
//
// Interface (keys are "folder/like/paths"):
//   put(key, readableStream, size)      -> Promise
//   get(key, { start, end })            -> Promise<{ stream, size } | null>
//   head(key)                           -> Promise<size | null>
//   del(key)                            -> Promise
//   list(prefix)                        -> Promise<[{ name, size }]>   (name = part after prefix)
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const https = require('node:https');
const { pipeline } = require('node:stream/promises');

const sha256hex = (s) => crypto.createHash('sha256').update(s).digest('hex');
const hmac = (key, s) => crypto.createHmac('sha256', key).update(s).digest();
const enc = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);

// AWS Signature Version 4. `headers` must include host and x-amz-date; returns the Authorization value.
function sigv4({ method, pathname, query = {}, headers, payloadHash, region, service = 's3', accessKeyId, secretAccessKey }) {
  const amzDate = headers['x-amz-date'];
  const date = amzDate.slice(0, 8);
  const canonicalUri = pathname.split('/').map(enc).join('/');
  const canonicalQuery = Object.keys(query).sort().map((k) => `${enc(k)}=${enc(query[k])}`).join('&');
  const names = Object.keys(headers).map((h) => h.toLowerCase()).sort();
  const lower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), String(v).trim().replace(/\s+/g, ' ')]));
  const canonicalHeaders = names.map((n) => `${n}:${lower[n]}\n`).join('');
  const signedHeaders = names.join(';');
  const canonicalRequest = [method, canonicalUri, canonicalQuery, canonicalHeaders, signedHeaders, payloadHash].join('\n');
  const scope = `${date}/${region}/${service}/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, sha256hex(canonicalRequest)].join('\n');
  const kSigning = hmac(hmac(hmac(hmac(`AWS4${secretAccessKey}`, date), region), service), 'aws4_request');
  const signature = crypto.createHmac('sha256', kSigning).update(stringToSign).digest('hex');
  return `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
}

function s3Storage(cfg) {
  const base = new URL(cfg.endpoint.replace(/\/+$/, ''));
  const lib = base.protocol === 'http:' ? http : https;
  const prefix = (cfg.prefix || '').replace(/^\/+|\/+$/g, '');
  const keyOf = (k) => (prefix ? `${prefix}/${k}` : k);
  const region = cfg.region || 'us-east-1';

  function request(method, key, { query = {}, headers = {}, body, size } = {}) {
    const pathname = `${base.pathname.replace(/\/$/, '')}/${cfg.bucket}${key === null ? '' : `/${keyOf(key)}`}`;
    const amzDate = new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
    const payloadHash = body ? 'UNSIGNED-PAYLOAD' : sha256hex('');
    const h = { host: base.host, 'x-amz-date': amzDate, 'x-amz-content-sha256': payloadHash, ...headers };
    if (size !== undefined) h['content-length'] = String(size);
    h.authorization = sigv4({ method, pathname, query, headers: h, payloadHash, region, accessKeyId: cfg.accessKeyId, secretAccessKey: cfg.secretAccessKey });
    const qs = Object.keys(query).sort().map((k) => `${enc(k)}=${enc(query[k])}`).join('&');
    return new Promise((resolve, reject) => {
      const req = lib.request({ method, hostname: base.hostname, port: base.port || undefined, path: pathname.split('/').map(enc).join('/') + (qs ? `?${qs}` : ''), headers: h }, resolve);
      req.on('error', reject);
      if (body) pipeline(body, req).catch(reject); else req.end();
    });
  }
  const text = (res) => new Promise((resolve) => { let d = ''; res.setEncoding('utf8'); res.on('data', (c) => { d += c; }); res.on('end', () => resolve(d)); });
  async function check(res, ok = [200]) {
    if (ok.includes(res.statusCode)) return res;
    const body = await text(res);
    const code = /<Code>([^<]+)<\/Code>/.exec(body)?.[1];
    // The provider's own reason, e.g. Backblaze: "Cannot upload files, storage cap exceeded. See the Caps & Alerts page…"
    const msg = /<Message>([^<]+)<\/Message>/.exec(body)?.[1]?.replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').trim().slice(0, 240);
    throw new Error(`storage error ${res.statusCode}${code ? ` ${code}` : ''}${msg && msg !== code ? `: ${msg}` : ''}`);
  }
  return {
    kind: 's3',
    async put(key, stream, size) { const r = await request('PUT', key, { body: stream, size }); await check(r); r.resume(); },
    async get(key, range = {}) {
      const headers = {};
      if (range.start !== undefined) headers.range = `bytes=${range.start}-${range.end ?? ''}`;
      const r = await request('GET', key, { headers });
      if (r.statusCode === 404) { r.resume(); return null; }
      await check(r, [200, 206]);
      return { stream: r, size: +r.headers['content-length'] };
    },
    async head(key) {
      const r = await request('HEAD', key);
      r.resume();
      if (r.statusCode === 404) return null;
      await check(r);
      return +r.headers['content-length'];
    },
    async del(key) { const r = await request('DELETE', key); await check(r, [200, 204, 404]); r.resume(); },
    async list(pfx) {
      const out = [];
      let token;
      do {
        const query = { 'list-type': '2', prefix: keyOf(pfx) };
        if (token) query['continuation-token'] = token;
        const body = await text(await check(await request('GET', null, { query })));
        for (const m of body.matchAll(/<Contents>([\s\S]*?)<\/Contents>/g)) {
          const key = /<Key>([^<]*)<\/Key>/.exec(m[1])[1].replace(/&amp;/g, '&');
          out.push({ name: key.slice(keyOf(pfx).length), size: +/<Size>(\d+)<\/Size>/.exec(m[1])[1] });
        }
        token = /<IsTruncated>true<\/IsTruncated>/.test(body) ? /<NextContinuationToken>([^<]+)</.exec(body)?.[1] : null;
      } while (token);
      return out;
    },
  };
}

function fsStorage(dir) {
  const file = (k) => {
    const p = path.resolve(dir, k);
    if (!p.startsWith(path.resolve(dir) + path.sep)) throw new Error('bad key');
    return p;
  };
  return {
    kind: 'disk',
    async put(key, stream, size) {
      const f = file(key);
      fs.mkdirSync(path.dirname(f), { recursive: true });
      const tmp = `${f}.${crypto.randomBytes(6).toString('hex')}.tmp`;
      await pipeline(stream, fs.createWriteStream(tmp, { mode: 0o600 }));
      if (size !== undefined && fs.statSync(tmp).size !== size) { fs.rmSync(tmp, { force: true }); throw new Error('upload size mismatch'); }
      fs.renameSync(tmp, f);
    },
    async get(key, range = {}) {
      const f = file(key);
      if (!fs.existsSync(f)) return null;
      return { stream: fs.createReadStream(f, { start: range.start, end: range.end }), size: fs.statSync(f).size };
    },
    async head(key) { const f = file(key); return fs.existsSync(f) ? fs.statSync(f).size : null; },
    async del(key) { fs.rmSync(file(key), { force: true }); },
    async list(pfx) {
      const d = file(pfx.replace(/\/+$/, ''));
      if (!fs.existsSync(d)) return [];
      return fs.readdirSync(d, { withFileTypes: true }).filter((e) => e.isFile() && !e.name.endsWith('.tmp'))
        .map((e) => ({ name: e.name, size: fs.statSync(path.join(d, e.name)).size }));
    },
  };
}

module.exports = { s3Storage, fsStorage, sigv4 };
