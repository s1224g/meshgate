'use strict';
// Minimal RFC 6455 WebSocket server side (no dependencies). Enough for the
// remote-desktop tunnels: text + binary messages, ping/pong, close.
const crypto = require('node:crypto');
const { EventEmitter } = require('node:events');

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_MESSAGE = 16 * 1024 * 1024;

class WsConnection extends EventEmitter {
  constructor(socket) {
    super();
    this.socket = socket;
    this.open = true;
    this.buf = Buffer.alloc(0);
    this.parts = [];
    this.partsLen = 0;
    this.partsOp = 0;
    socket.setNoDelay(true);
    socket.on('data', (d) => this._onData(d));
    socket.on('close', () => this._closed(1006, ''));
    socket.on('error', () => this._closed(1006, ''));
  }

  _closed(code, reason) {
    if (!this.open) return;
    this.open = false;
    this.socket.destroy();
    this.emit('close', code, reason);
  }

  _frame(op, payload) {
    const len = payload.length;
    let head;
    if (len < 126) { head = Buffer.alloc(2); head[1] = len; }
    else if (len < 65536) { head = Buffer.alloc(4); head[1] = 126; head.writeUInt16BE(len, 2); }
    else { head = Buffer.alloc(10); head[1] = 127; head.writeBigUInt64BE(BigInt(len), 2); }
    head[0] = 0x80 | op;
    return Buffer.concat([head, payload]);
  }

  send(data) {
    if (!this.open) return;
    const bin = Buffer.isBuffer(data);
    this.socket.write(this._frame(bin ? 2 : 1, bin ? data : Buffer.from(String(data), 'utf8')));
  }

  close(code = 1000, reason = '') {
    if (!this.open) return;
    const r = Buffer.from(String(reason).slice(0, 120), 'utf8');
    const p = Buffer.alloc(2 + r.length);
    p.writeUInt16BE(code, 0); r.copy(p, 2);
    this.socket.end(this._frame(8, p));
    this.open = false;
    setTimeout(() => this.socket.destroy(), 1000).unref();
    this.emit('close', code, reason);
  }

  _onData(chunk) {
    this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
    while (this.open && this.buf.length >= 2) {
      const b0 = this.buf[0], b1 = this.buf[1];
      const fin = !!(b0 & 0x80), op = b0 & 0x0f, masked = !!(b1 & 0x80);
      let len = b1 & 0x7f, off = 2;
      if (len === 126) { if (this.buf.length < 4) return; len = this.buf.readUInt16BE(2); off = 4; }
      else if (len === 127) {
        if (this.buf.length < 10) return;
        const big = this.buf.readBigUInt64BE(2);
        if (big > BigInt(MAX_MESSAGE)) return this.close(1009, 'message too big');
        len = Number(big); off = 10;
      }
      if (!masked) return this.close(1002, 'client frames must be masked');
      if (this.buf.length < off + 4 + len) return;
      const mask = this.buf.subarray(off, off + 4);
      const payload = Buffer.from(this.buf.subarray(off + 4, off + 4 + len));
      for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i & 3];
      this.buf = this.buf.subarray(off + 4 + len);

      if (op === 8) {
        const code = payload.length >= 2 ? payload.readUInt16BE(0) : 1005;
        this.close(code === 1005 ? 1000 : code);
        return;
      }
      if (op === 9) { this.socket.write(this._frame(10, payload)); continue; }
      if (op === 10) continue;
      if (op === 1 || op === 2) { this.parts = []; this.partsLen = 0; this.partsOp = op; }
      else if (op !== 0) return this.close(1002, 'unknown opcode');
      this.parts.push(payload);
      this.partsLen += payload.length;
      if (this.partsLen > MAX_MESSAGE) return this.close(1009, 'message too big');
      if (!fin) continue;
      const msg = Buffer.concat(this.parts);
      this.parts = [];
      this.emit('message', this.partsOp === 1 ? msg.toString('utf8') : msg, this.partsOp === 2);
    }
  }
}

// Completes the HTTP upgrade. Returns a WsConnection, or null after refusing.
function accept(req, socket, { protocol } = {}) {
  const key = req.headers['sec-websocket-key'];
  if (req.headers.upgrade?.toLowerCase() !== 'websocket' || !key) {
    socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    return null;
  }
  const accepted = crypto.createHash('sha1').update(key + GUID).digest('base64');
  const offered = String(req.headers['sec-websocket-protocol'] || '').split(',').map((s) => s.trim());
  const lines = ['HTTP/1.1 101 Switching Protocols', 'Upgrade: websocket', 'Connection: Upgrade', `Sec-WebSocket-Accept: ${accepted}`];
  if (protocol && offered.includes(protocol)) lines.push(`Sec-WebSocket-Protocol: ${protocol}`);
  socket.write(`${lines.join('\r\n')}\r\n\r\n`);
  return new WsConnection(socket);
}

function reject(socket, status, message) {
  socket.end(`HTTP/1.1 ${status} ${message}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
}

module.exports = { accept, reject };
