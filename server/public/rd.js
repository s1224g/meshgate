'use strict';
/* Remote desktop window: gets a one-time token from the API, then streams the
   desktop through /api/rd/tunnel using the Apache Guacamole browser client. */

const G = window.Guacamole;
const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.hash.slice(1));
const tid = params.get('t');
const targetId = params.get('id');

let client = null;
let keyboard = null;
let fit = true;
let ended = false;

function status(text, buttons = []) {
  $('status').classList.toggle('hidden', !text);
  $('status-text').textContent = text || '';
  $('status-actions').replaceChildren(...buttons.map(([label, fn]) => {
    const b = document.createElement('button');
    b.textContent = label; b.onclick = fn; return b;
  }));
}
const again = [['Reconnect', () => location.reload()], ['Close window', () => window.close()]];

async function getToken() {
  const res = await fetch(`/api/t/${encodeURIComponent(tid)}/rd/targets/${encodeURIComponent(targetId)}/connect`, {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-meshgate': '1' }, body: '{}',
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401) throw new Error('Your sign-in has expired. Sign in again in the console, then reconnect.');
  if (!res.ok) throw new Error(data.error || `Could not start the session (${res.status}).`);
  return data;
}

function rescale() {
  if (!client) return;
  const d = client.getDisplay();
  const w = d.getWidth(), h = d.getHeight();
  if (w && h) d.scale(fit ? Math.min(window.innerWidth / w, window.innerHeight / h, 1) : 1);
}

async function start() {
  if (!G) {
    const box = document.createElement('div');
    box.innerHTML = 'The remote desktop client is not installed on this server.<br><br>An administrator can add it by running<br><code>node scripts/fetch-guacamole-client.js</code><br>in the server's app folder.';
    $('status-text').replaceChildren(box);
    return;
  }
  if (!tid || !targetId) return status('No computer selected.');

  let info;
  try { info = await getToken(); } catch (e) { return status(e.message, again); }
  document.title = `${info.name} — SBS Command Center`;
  $('title').textContent = info.name;
  status(`Connecting to ${info.name}…`);

  const tunnel = new G.WebSocketTunnel('/api/rd/tunnel');
  client = new G.Client(tunnel);
  const display = client.getDisplay();
  const el = display.getElement();
  $('display').appendChild(el);

  client.onstatechange = (state) => {
    // 0 idle, 1 connecting, 2 waiting, 3 connected, 4 disconnecting, 5 disconnected
    if (state === 3) { status(''); $('display').focus(); setTimeout(() => $('bar').classList.remove('pinned'), 2500); }
    if (state === 5 && !ended) { ended = true; status('The session has ended.', again); }
  };
  client.onerror = (err) => { ended = true; status(err.message || 'The connection failed.', again); };
  display.onresize = rescale;

  // Remote → local clipboard
  client.onclipboard = (stream, mimetype) => {
    if (!/^text\//.test(mimetype)) return;
    const reader = new G.StringReader(stream);
    let text = '';
    reader.ontext = (t) => { text += t; };
    reader.onend = () => { $('clip-text').value = text; navigator.clipboard?.writeText(text).catch(() => {}); };
  };

  // Mouse and touch (coordinates divided by the display scale)
  const send = (e) => client.sendMouseState(e.state, true);
  new G.Mouse(el).onEach(['mousedown', 'mouseup', 'mousemove'], send);
  new G.Mouse.Touchscreen(el).onEach(['mousedown', 'mouseup', 'mousemove'], send);

  // Keyboard only while the remote screen has focus
  keyboard = new G.Keyboard($('display'));
  keyboard.onkeydown = (k) => { client.sendKeyEvent(1, k); return false; };
  keyboard.onkeyup = (k) => client.sendKeyEvent(0, k);
  $('display').addEventListener('blur', () => keyboard.reset());

  const q = new URLSearchParams({
    token: info.token,
    width: String(window.innerWidth), height: String(window.innerHeight),
    dpi: String(Math.min(Math.round(96 * (window.devicePixelRatio || 1)), 192)),
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || '',
  });
  client.connect(q.toString());

  let t;
  window.addEventListener('resize', () => {
    clearTimeout(t);
    t = setTimeout(() => { client.sendSize(window.innerWidth, window.innerHeight); rescale(); }, 300);
  });
  // Local → remote clipboard when this window regains focus (if the browser allows it)
  window.addEventListener('focus', async () => {
    try { const text = await navigator.clipboard.readText(); if (text) sendClipboard(text); } catch { /* not permitted */ }
  });
}

function sendClipboard(text) {
  if (!client) return;
  const w = new G.StringWriter(client.createClipboardStream('text/plain'));
  w.sendText(text); w.sendEnd();
}

$('b-cad').onclick = () => {
  if (!client) return;
  const keys = [0xFFE3, 0xFFE9, 0xFFFF]; // Control_L, Alt_L, Delete
  keys.forEach((k) => client.sendKeyEvent(1, k));
  keys.reverse().forEach((k) => client.sendKeyEvent(0, k));
  $('display').focus();
};
$('b-clip').onclick = () => $('clip').classList.toggle('hidden');
$('clip-close').onclick = () => { $('clip').classList.add('hidden'); $('display').focus(); };
$('clip-send').onclick = () => { sendClipboard($('clip-text').value); $('clip').classList.add('hidden'); $('display').focus(); };
$('b-fit').onclick = (e) => { fit = !fit; e.target.textContent = `Fit: ${fit ? 'on' : 'off'}`; rescale(); };
$('b-full').onclick = () => {
  if (document.fullscreenElement) document.exitFullscreen();
  else document.documentElement.requestFullscreen?.().then(() => navigator.keyboard?.lock?.().catch(() => {}));
};
$('b-pin').onclick = () => $('bar').classList.toggle('pinned');
$('b-end').onclick = () => { ended = true; client?.disconnect(); status('Disconnected.', again); };
window.addEventListener('beforeunload', () => client?.disconnect());

start();
