'use strict';
// Stand-in for the Windows screen helper: speaks the same framing to the agent.
const net = require('node:net');
const arg = (k) => process.argv[process.argv.indexOf(`--${k}`) + 1];
const frame = (type, payload) => { const b = Buffer.alloc(5 + payload.length); b.writeUInt32BE(payload.length + 1, 0); b[4] = type; payload.copy(b, 5); return b; };
const json = (o) => frame(2, Buffer.from(JSON.stringify(o)));
const viewer = Buffer.from(arg('viewer'), 'base64').toString('utf8');
const sock = net.connect(+arg('port'), '127.0.0.1', () => {
  sock.write(frame(3, Buffer.from(arg('secret'))));
  if (viewer.startsWith('deny')) { sock.end(json({ t: 'denied', message: `declined (ask=${arg('ask')})` })); return; }
  sock.write(json({ t: 'ready', ask: arg('ask'), viewer }));
  sock.write(json({ t: 'size', w: 64, h: 32 }));
  const tile = Buffer.concat([Buffer.from([0, 0, 0, 0, 64, 0, 32, 0]), Buffer.from('JPEG-BYTES')]);
  sock.write(frame(1, tile));
});
let buf = Buffer.alloc(0);
sock.on('data', (d) => {
  buf = Buffer.concat([buf, d]);
  while (buf.length >= 4 && buf.length >= 4 + buf.readUInt32BE(0)) {
    const len = buf.readUInt32BE(0);
    const msg = buf.subarray(5, 4 + len).toString('utf8');
    buf = buf.subarray(4 + len);
    sock.write(json({ t: 'echo', got: JSON.parse(msg) }));
  }
});
sock.on('close', () => process.exit(0));
sock.on('error', () => process.exit(1));
