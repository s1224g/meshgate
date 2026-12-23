'use strict';
/* Screen-sharing viewer: draws JPEG tiles from the agent on a canvas and sends
   mouse/keyboard input back. Keys are sent as PC scan codes, so the remote
   keyboard layout decides which character they produce. */

const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.hash.slice(1));
const tid = params.get('t');
const nid = params.get('id');
const supportId = params.get('support'); // Help Desk session (SBS Quick Support on the customer's computer)
const canvas = $('screen');
const ctx = canvas.getContext('2d');
let sock = null;
let fit = true;
let live = false;
let ended = false;

function status(text, buttons = []) {
  $('status').classList.toggle('hidden', !text);
  $('status-text').textContent = text || '';
  $('status-actions').replaceChildren(...buttons.map(([label, fn]) => {
    const b = document.createElement('button');
    b.textContent = label; b.onclick = fn; return b;
  }));
}
const again = [['Try again', () => location.reload()], ['Close window', () => window.close()]];
const finish = (text) => { if (ended) return; ended = true; live = false; status(text, again); };

function layout() {
  const w = canvas.width, h = canvas.height;
  const s = fit ? Math.min(window.innerWidth / w, window.innerHeight / h, 1) : 1;
  canvas.style.width = `${Math.round(w * s)}px`;
  canvas.style.height = `${Math.round(h * s)}px`;
}
window.addEventListener('resize', layout);

// Tiles are decoded asynchronously; drawing in arrival order keeps the picture consistent.
let drawing = Promise.resolve();
function drawTile(buf) {
  const v = new DataView(buf);
  const x = v.getUint16(0, true), y = v.getUint16(2, true);
  const blob = new Blob([new Uint8Array(buf, 8)], { type: 'image/jpeg' });
  const decoded = createImageBitmap(blob).catch(() => null);
  drawing = drawing.then(() => decoded).then((img) => { if (img) { ctx.drawImage(img, x, y); img.close(); } });
}

function send(o) { if (live && sock && sock.readyState === 1) sock.send(JSON.stringify(o)); }

async function start() {
  if (!supportId && (!tid || !nid)) return status('No computer selected.');
  let info;
  try {
    const res = await fetch(supportId ? `/api/support/sessions/${encodeURIComponent(supportId)}/view` : `/api/t/${encodeURIComponent(tid)}/nodes/${encodeURIComponent(nid)}/screen`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-meshgate': '1' }, body: '{}' });
    info = await res.json().catch(() => ({}));
    if (res.status === 401) throw new Error('Your sign-in has expired. Sign in again in the console, then try again.');
    if (!res.ok) throw new Error(info.error || `Could not start (${res.status}).`);
  } catch (e) { return finish(e.message); }
  document.title = `${info.name} — SBS Command Center`;
  $('title').textContent = info.name;
  status(supportId ? `Connecting to support session ${info.code}…` : info.mode === 'ask' ? `Asking the person at ${info.name} for permission…` : `Connecting to ${info.name}…`);

  sock = new WebSocket(`${location.protocol === 'https:' ? 'wss:' : 'ws:'}//${location.host}${supportId ? '/api/support/viewer' : '/api/screen/tunnel'}?token=${encodeURIComponent(info.token)}`);
  sock.binaryType = 'arraybuffer';
  sock.onmessage = (ev) => {
    if (typeof ev.data !== 'string') { drawTile(ev.data); return; }
    let m;
    try { m = JSON.parse(ev.data); } catch { return; }
    if (m.t === 'size') { canvas.width = m.w; canvas.height = m.h; layout(); }
    else if (m.t === 'ready') { live = true; status(''); $('display').focus(); setTimeout(() => $('bar').classList.remove('pinned'), 2500); }
    else if (m.t === 'status') {
      if (m.s === 'locked') status(m.message || 'The computer is locked.');
      else if (m.s === 'active') status('');
      else if (supportId && m.s === 'waiting') { live = false; status(m.message || 'Waiting for the customer…'); }
      else if (!live) status(m.message || 'Connecting…');
    } else if (m.t === 'denied') finish(m.message || 'The person at the computer declined.');
    else if (m.t === 'error') finish(m.message || 'Screen sharing failed.');
  };
  sock.onclose = () => finish(live ? 'The session has ended.' : 'Could not connect to the computer.');
}

// ---------- input ----------
function point(e) {
  const r = canvas.getBoundingClientRect();
  return { x: Math.round((e.clientX - r.left) * (canvas.width / r.width)), y: Math.round((e.clientY - r.top) * (canvas.height / r.height)) };
}
let lastMove = 0, pendingMove = null;
canvas.addEventListener('mousemove', (e) => {
  pendingMove = point(e);
  const now = performance.now();
  if (now - lastMove > 16) { lastMove = now; send({ t: 'm', ...pendingMove }); pendingMove = null; }
});
canvas.addEventListener('mousedown', (e) => { e.preventDefault(); $('display').focus(); send({ t: 'b', b: e.button, d: true, ...point(e) }); });
canvas.addEventListener('mouseup', (e) => { e.preventDefault(); send({ t: 'b', b: e.button, d: false, ...point(e) }); });
canvas.addEventListener('contextmenu', (e) => e.preventDefault());
canvas.addEventListener('wheel', (e) => { e.preventDefault(); send({ t: 'w', d: e.deltaY > 0 ? -120 : 120 }); }, { passive: false });

// PC set-1 scan codes by KeyboardEvent.code; [code, extended]
const SC = {
  Escape: 0x01, Digit1: 0x02, Digit2: 0x03, Digit3: 0x04, Digit4: 0x05, Digit5: 0x06, Digit6: 0x07, Digit7: 0x08, Digit8: 0x09, Digit9: 0x0A, Digit0: 0x0B,
  Minus: 0x0C, Equal: 0x0D, Backspace: 0x0E, Tab: 0x0F, KeyQ: 0x10, KeyW: 0x11, KeyE: 0x12, KeyR: 0x13, KeyT: 0x14, KeyY: 0x15, KeyU: 0x16, KeyI: 0x17,
  KeyO: 0x18, KeyP: 0x19, BracketLeft: 0x1A, BracketRight: 0x1B, Enter: 0x1C, ControlLeft: 0x1D, KeyA: 0x1E, KeyS: 0x1F, KeyD: 0x20, KeyF: 0x21, KeyG: 0x22,
  KeyH: 0x23, KeyJ: 0x24, KeyK: 0x25, KeyL: 0x26, Semicolon: 0x27, Quote: 0x28, Backquote: 0x29, ShiftLeft: 0x2A, Backslash: 0x2B, KeyZ: 0x2C, KeyX: 0x2D,
  KeyC: 0x2E, KeyV: 0x2F, KeyB: 0x30, KeyN: 0x31, KeyM: 0x32, Comma: 0x33, Period: 0x34, Slash: 0x35, ShiftRight: 0x36, NumpadMultiply: 0x37, AltLeft: 0x38,
  Space: 0x39, CapsLock: 0x3A, F1: 0x3B, F2: 0x3C, F3: 0x3D, F4: 0x3E, F5: 0x3F, F6: 0x40, F7: 0x41, F8: 0x42, F9: 0x43, F10: 0x44, NumLock: 0x45,
  ScrollLock: 0x46, Numpad7: 0x47, Numpad8: 0x48, Numpad9: 0x49, NumpadSubtract: 0x4A, Numpad4: 0x4B, Numpad5: 0x4C, Numpad6: 0x4D, NumpadAdd: 0x4E,
  Numpad1: 0x4F, Numpad2: 0x50, Numpad3: 0x51, Numpad0: 0x52, NumpadDecimal: 0x53, IntlBackslash: 0x56, F11: 0x57, F12: 0x58,
};
const SC_EXT = {
  NumpadEnter: 0x1C, ControlRight: 0x1D, NumpadDivide: 0x35, PrintScreen: 0x37, AltRight: 0x38, Home: 0x47, ArrowUp: 0x48, PageUp: 0x49, ArrowLeft: 0x4B,
  ArrowRight: 0x4D, End: 0x4F, ArrowDown: 0x50, PageDown: 0x51, Insert: 0x52, Delete: 0x53, MetaLeft: 0x5B, MetaRight: 0x5C, ContextMenu: 0x5D,
};
const held = new Set();
function key(e, down) {
  if (!live || document.activeElement !== $('display')) return;
  const sc = SC[e.code] ?? SC_EXT[e.code];
  if (sc === undefined) return;
  e.preventDefault();
  if (down) held.add(e.code); else held.delete(e.code);
  send({ t: 'k', sc, e: e.code in SC_EXT, d: down });
}
$('display').addEventListener('keydown', (e) => key(e, true));
$('display').addEventListener('keyup', (e) => key(e, false));
// Release held keys (e.g. Alt after Alt+Tab) when focus leaves, so nothing stays stuck down remotely.
$('display').addEventListener('blur', () => {
  for (const code of held) send({ t: 'k', sc: SC[code] ?? SC_EXT[code], e: code in SC_EXT, d: false });
  held.clear();
});

// ---------- toolbar ----------
$('b-type').onclick = () => { $('typebox').classList.toggle('hidden'); $('type-text').focus(); };
$('type-close').onclick = () => { $('typebox').classList.add('hidden'); $('display').focus(); };
$('type-send').onclick = () => { send({ t: 'type', text: $('type-text').value }); $('type-text').value = ''; $('typebox').classList.add('hidden'); $('display').focus(); };
$('b-fit').onclick = (e) => { fit = !fit; e.target.textContent = `Fit: ${fit ? 'on' : 'off'}`; layout(); };
$('b-full').onclick = () => {
  if (document.fullscreenElement) document.exitFullscreen();
  else document.documentElement.requestFullscreen?.().then(() => navigator.keyboard?.lock?.().catch(() => {}));
};
$('b-pin').onclick = () => $('bar').classList.toggle('pinned');
$('b-end').onclick = () => { ended = true; live = false; sock?.close(); status('Disconnected.', again); };
window.addEventListener('beforeunload', () => sock?.close());

start();
