'use strict';
// Guacamole protocol helpers: instructions are "LEN.VALUE,LEN.VALUE,...;"
// where LEN counts Unicode code points (not bytes or UTF-16 units).
const { StringDecoder } = require('node:string_decoder');

const cpLen = (s) => { let n = 0; for (const _ of s) n++; return n; };

function encode(...elements) {
  return elements.map((e) => { const s = String(e); return `${cpLen(s)}.${s}`; }).join(',') + ';';
}

// Scans `str` from `start` for one complete instruction. Returns
// { end, elements } (end = index after ';') or null when more data is needed.
function scan(str, start) {
  const elements = [];
  let i = start;
  for (;;) {
    const dot = str.indexOf('.', i);
    if (dot === -1) return null;
    const lenText = str.slice(i, dot);
    if (!/^\d{1,9}$/.test(lenText)) throw new Error('malformed Guacamole instruction');
    let need = +lenText, j = dot + 1;
    while (need > 0) {
      if (j >= str.length) return null;
      j += str.codePointAt(j) > 0xffff ? 2 : 1;
      need--;
    }
    if (j >= str.length) return null;
    elements.push(str.slice(dot + 1, j));
    const term = str[j];
    if (term === ';') return { end: j + 1, elements };
    if (term !== ',') throw new Error('malformed Guacamole instruction');
    i = j + 1;
  }
}

// Turns a byte stream into whole instructions (as raw text, so they can be
// forwarded untouched) — WebSocket messages must not split an instruction.
class StreamParser {
  constructor() { this.decoder = new StringDecoder('utf8'); this.buf = ''; }

  // Returns { text, instructions:[elements...] } for all complete instructions.
  push(bytes) {
    this.buf += typeof bytes === 'string' ? bytes : this.decoder.write(bytes);
    if (this.buf.length > 8 * 1024 * 1024) throw new Error('Guacamole instruction too large');
    const instructions = [];
    let pos = 0, r;
    while ((r = scan(this.buf, pos))) { instructions.push(r.elements); pos = r.end; }
    const text = this.buf.slice(0, pos);
    this.buf = this.buf.slice(pos);
    return { text, instructions };
  }
}

module.exports = { encode, scan, StreamParser, cpLen };
