'use strict';
// Backup storage errors carry the provider's own reason (e.g. Backblaze's "storage cap exceeded").
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { s3Storage } = require('../server/lib/storage');

test('a 403 includes the provider message', async () => {
  const srv = http.createServer((req, res) => {
    req.resume();
    res.writeHead(403, { 'content-type': 'application/xml' });
    res.end('<?xml version="1.0"?><Error><Code>AccessDenied</Code><Message>Cannot upload files, storage cap exceeded. See the Caps &amp; Alerts page to increase your cap.</Message></Error>');
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const st = s3Storage({ endpoint: `http://127.0.0.1:${srv.address().port}`, bucket: 'b', accessKeyId: 'k', secretAccessKey: 's', region: 'us-east-1' });
  await assert.rejects(st.put('x', require('node:stream').Readable.from([Buffer.from('hi')]), 2),
    { message: 'storage error 403 AccessDenied: Cannot upload files, storage cap exceeded. See the Caps & Alerts page to increase your cap.' });
  srv.close();
});
