'use strict';
/*
 * Help Desk: ad-hoc support sessions with people who don't have the agent (like GoToAssist,
 * TeamViewer QuickSupport or RemotePC's attended access).
 *
 * A technician creates a session and reads a 9-digit code to the customer. The customer goes to
 * /support, enters the code and runs "SBS Quick Support" (a small .cmd file for Windows). It opens a
 * WebSocket to /api/support/client and waits. When the technician clicks Connect, their browser
 * opens /api/support/viewer; the server tells Quick Support to start the same screen helper the agent
 * uses (the person clicks Allow, sees a red "being shared" bar with Stop sharing) and relays tiles and
 * input between the two, exactly like agent screen sharing. Each view is logged in the session log.
 */
const fs = require('node:fs');
const path = require('node:path');
const ws = require('./lib/ws');
const { URL } = require('node:url');

const CODE_MS = 60 * 60_000;            // a code must be entered within an hour
const SESSION_MS = 12 * 3600_000;       // a session ends by itself after 12 hours
const VIEW_TOKEN_MS = 60_000;
const CONSENT_MS = 90_000;
const MAX_VIEWER_MSG = 64 * 1024;

function install(deps) {
  const { route, db, cfg, requireUser, providerId, providerRole, HttpError, bad, audit, clientIp, U } = deps;
  const viewTokens = new Map(); // sha256 -> { sessionId, expires, email, name }
  const live = new Map();       // sessionId -> { client, viewer, view: { logId, connected } }
  const attempts = new Map();   // ip -> [times] (code guessing)

  // The screen helper the agent runs in the user's session, reused as is.
  const AGENT = path.join(__dirname, '..', 'agent', 'meshgate-agent.js');
  const helperSource = () => {
    const m = /const SCREEN_HELPER_PS1 = String\.raw`([\s\S]*?)\n`;/.exec(fs.readFileSync(AGENT, 'utf8'));
    if (!m) throw new Error('screen helper not found in the agent');
    return m[1];
  };

  function requireTech(req) {
    const u = requireUser(req);
    if (!u.is_superadmin && !providerRole(u)) throw new HttpError(403, 'only the provider\'s technicians run support sessions');
    return u;
  }
  const who = (u) => u.name || u.email;
  const fmtCode = (c) => `${c.slice(0, 3)} ${c.slice(3, 6)} ${c.slice(6)}`;

  // ---------- sessions ----------
  function expire() {
    const now = U.now();
    db.run("UPDATE support_sessions SET ended_at = ?, end_reason = 'code not used within an hour' WHERE ended_at IS NULL AND joined_at IS NULL AND code_expires_at < ?", now, now);
    for (const r of db.all('SELECT id FROM support_sessions WHERE ended_at IS NULL AND created_at < ?', now - SESSION_MS)) endSession(r.id, 'ended after 12 hours');
  }
  const STATE = (r, l) => (r.ended_at ? 'ended' : l?.view?.connected ? 'viewing' : l?.client ? 'online' : r.joined_at ? 'joined' : 'waiting');
  function publicSession(r) {
    const l = live.get(r.id);
    return {
      id: r.id, code: r.code, codeFormatted: fmtCode(r.code), tenantId: r.tenant_id, customer: r.tenant_id ? db.get('SELECT name FROM tenants WHERE id = ?', r.tenant_id)?.name || '' : '',
      ticketId: r.ticket_id, customerName: r.customer_name, note: r.note, createdBy: r.created_by_name, createdAt: r.created_at, codeExpiresAt: r.code_expires_at,
      joinedAt: r.joined_at, clientSeenAt: r.client_seen_at, connectedAt: r.connected_at, endedAt: r.ended_at, endReason: r.end_reason || '',
      client: JSON.parse(r.client_info || '{}'), clientIp: r.client_ip || '', state: STATE(r, l),
    };
  }
  function newCode() {
    for (let i = 0; i < 50; i++) {
      const c = String(100_000_000 + require('node:crypto').randomInt(900_000_000));
      if (!db.get('SELECT 1 FROM support_sessions WHERE code = ? AND ended_at IS NULL', c)) return c;
    }
    throw new HttpError(503, 'could not make a code; try again');
  }
  function endSession(id, reason) {
    db.run('UPDATE support_sessions SET ended_at = ?, end_reason = ? WHERE id = ? AND ended_at IS NULL', U.now(), String(reason).slice(0, 200), id);
    const l = live.get(id);
    if (!l) return;
    live.delete(id);
    if (l.viewer) { try { l.viewer.send(JSON.stringify({ t: 'error', message: `The support session has ended (${reason}).` })); } catch { /* gone */ } l.viewer.close(); }
    if (l.client) { try { l.client.send(JSON.stringify({ t: 'end', reason })); } catch { /* gone */ } setTimeout(() => l.client?.close(), 500); }
    endView(l, reason);
  }

  route('GET', '/api/support/sessions', ({ req }) => {
    requireTech(req);
    expire();
    const rows = db.all('SELECT * FROM support_sessions WHERE ended_at IS NULL OR created_at > ? ORDER BY ended_at IS NOT NULL, created_at DESC LIMIT 100', U.now() - 7 * 86400_000);
    return { sessions: rows.map(publicSession), supportUrl: cfg.publicUrl ? `${cfg.publicUrl}/support` : null };
  });
  route('POST', '/api/support/sessions', ({ req, body }) => {
    const u = requireTech(req);
    expire();
    const tenantId = body.tenantId && db.get('SELECT id FROM tenants WHERE id = ?', String(body.tenantId)) ? String(body.tenantId) : null;
    const ticketId = body.ticketId && db.get('SELECT id FROM tickets WHERE id = ?', String(body.ticketId)) ? String(body.ticketId) : null;
    const id = U.id('sup'), code = newCode(), now = U.now();
    db.run(`INSERT INTO support_sessions (id, code, tenant_id, ticket_id, customer_name, note, created_by, created_by_name, created_at, code_expires_at)
      VALUES (?,?,?,?,?,?,?,?,?,?)`, id, code, tenantId, ticketId, String(body.customerName || '').trim().slice(0, 120), String(body.note || '').trim().slice(0, 500), u.id, who(u), now, now + CODE_MS);
    audit(tenantId || providerId() || '', u.email, 'support.create', fmtCode(code), { customer: body.customerName || '' });
    return publicSession(db.get('SELECT * FROM support_sessions WHERE id = ?', id));
  });
  route('POST', '/api/support/sessions/:id/end', ({ req, p }) => {
    const u = requireTech(req);
    const r = db.get('SELECT * FROM support_sessions WHERE id = ?', p.id);
    if (!r) throw new HttpError(404, 'session not found');
    endSession(r.id, `ended by ${who(u)}`);
    return publicSession(db.get('SELECT * FROM support_sessions WHERE id = ?', r.id));
  });
  route('POST', '/api/support/sessions/:id/view', ({ req, p }) => {
    const u = requireTech(req);
    const r = db.get('SELECT * FROM support_sessions WHERE id = ?', p.id);
    if (!r) throw new HttpError(404, 'session not found');
    if (r.ended_at) throw new HttpError(410, 'this support session has ended');
    const token = U.token('svw', 32);
    viewTokens.set(U.sha256(token), { sessionId: r.id, expires: U.now() + VIEW_TOKEN_MS, email: u.email, name: who(u) });
    const info = JSON.parse(r.client_info || '{}');
    return { token, name: r.customer_name || info.host || `Support ${fmtCode(r.code)}`, code: fmtCode(r.code), online: !!live.get(r.id)?.client };
  });

  // ---------- the customer's side (no sign-in) ----------
  function limited(ip) {
    const now = U.now(), list = (attempts.get(ip) || []).filter((t) => now - t < 10 * 60_000);
    attempts.set(ip, list);
    if (list.length >= 12) return true;
    list.push(now);
    return false;
  }
  route('POST', '/api/support/join', ({ req, body }) => {
    const ip = clientIp(req);
    if (limited(ip)) throw new HttpError(429, 'too many tries; wait a few minutes and check the code with your technician');
    expire();
    const code = String(body.code || '').replace(/\D/g, '');
    if (code.length !== 9) throw bad('the code has 9 digits');
    const r = db.get('SELECT * FROM support_sessions WHERE code = ? AND ended_at IS NULL', code);
    if (!r) throw new HttpError(404, 'that code is not valid or has expired; check it with your technician');
    const token = U.token('sqs', 32);
    db.run('UPDATE support_sessions SET client_token_hash = ?, joined_at = COALESCE(joined_at, ?), client_ip = ? WHERE id = ?', U.sha256(token), U.now(), ip, r.id);
    attempts.delete(ip);
    return { technician: r.created_by_name, token, download: `/api/support/download/${token}/SBS-Quick-Support.cmd`, code: fmtCode(r.code) };
  });
  const byToken = (token) => db.get('SELECT * FROM support_sessions WHERE client_token_hash = ? AND ended_at IS NULL', U.sha256(String(token || '')));
  route('GET', '/api/support/status/:token', ({ p }) => {
    const r = byToken(p.token);
    if (!r) return { state: 'ended' };
    return { state: STATE(r, live.get(r.id)), technician: r.created_by_name };
  });
  route('GET', '/api/support/download/:token/:file', ({ req, res, p }) => {
    const r = byToken(p.token);
    if (!r) { res.writeHead(410, { 'content-type': 'text/plain' }); res.end('This support session has ended. Ask your technician for a new code.'); return undefined; }
    const origin = cfg.publicUrl || `${req.headers['x-forwarded-proto'] || 'http'}://${req.headers.host}`;
    const body = quickSupportCmd(origin, p.token, r.created_by_name);
    res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-disposition': 'attachment; filename="SBS-Quick-Support.cmd"', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
    res.end(body);
    return undefined;
  });

  // ---------- SBS Quick Support (Windows): a .cmd that extracts and runs a PowerShell script ----------
  function quickSupportCmd(origin, token, tech) {
    const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
    const wsUrl = `${origin.replace(/^http/, 'ws')}/api/support/client?token=${token}`;
    const ps = QS_PS1
      .replace('__WSURL__', wsUrl).replace('__ORIGIN__', origin).replace('__TECH__', b64(tech))
      .replace('__HELPER__', b64(helperSource()));
    const cmd = [
      '@echo off',
      'title SBS Quick Support',
      'set "QS_FILE=%~f0"',
      'set "QS_PS1=%TEMP%\\sbs-quick-support-%RANDOM%%RANDOM%.ps1"',
      // Copy the PowerShell part (everything after the marker line) to a file, then run it.
      'powershell -NoProfile -ExecutionPolicy Bypass -Command "$l=[IO.File]::ReadAllLines($env:QS_FILE); $i=[array]::IndexOf($l,\'#SBS-QUICK-SUPPORT\'); [IO.File]::WriteAllLines($env:QS_PS1, $l[($i+1)..($l.Length-1)], (New-Object Text.UTF8Encoding $true))"',
      'powershell -NoProfile -ExecutionPolicy Bypass -File "%QS_PS1%"',
      'del "%QS_PS1%" >nul 2>&1',
      'exit /b',
      '#SBS-QUICK-SUPPORT',
      ps,
    ].join('\r\n');
    return `${cmd.replace(/\r?\n/g, '\r\n')}\r\n`;
  }

  // ---------- tunnels ----------
  function endView(l, reason) {
    if (!l.view) return;
    const v = l.view;
    l.view = null;
    db.run('UPDATE screen_sessions SET ended_at = ?, end_reason = ? WHERE id = ? AND ended_at IS NULL', U.now(), String(reason || 'closed').slice(0, 200), v.logId);
    clearTimeout(v.timer);
  }
  function startView(l, r) {
    if (!l.client || !l.viewer || l.view) return;
    const info = JSON.parse(r.client_info || '{}');
    const logId = U.id('scr');
    db.run(`INSERT INTO screen_sessions (id, tenant_id, node_id, node_name, user_id, user_email, client_ip, requested_at) VALUES (?,?,?,?,?,?,?,?)`,
      logId, r.tenant_id || providerId() || db.get('SELECT id FROM tenants ORDER BY created_at LIMIT 1')?.id, null,
      `Help Desk ${fmtCode(r.code)}: ${r.customer_name || info.host || 'customer'}${info.user ? ` (${info.user})` : ''}`.slice(0, 200), null, l.viewerEmail, l.viewerIp, U.now());
    l.view = { logId, connected: false };
    l.view.timer = setTimeout(() => { if (l.view && !l.view.connected) { l.viewer?.send(JSON.stringify({ t: 'error', message: 'The customer did not allow the connection.' })); l.viewer?.close(); } }, CONSENT_MS);
    l.client.send(JSON.stringify({ t: 'start', viewer: Buffer.from(l.viewerName || 'Your technician', 'utf8').toString('base64') }));
    l.viewer.send(JSON.stringify({ t: 'status', s: 'asking', message: 'Asking the customer to click Allow…' }));
  }

  function onClient(req, socket, url) {
    const r = byToken(url.searchParams.get('token'));
    if (!r) return ws.reject(socket, 403, 'Forbidden');
    const conn = ws.accept(req, socket);
    if (!conn) return;
    let l = live.get(r.id);
    if (!l) { l = { client: null, viewer: null, view: null }; live.set(r.id, l); }
    if (l.client) { try { l.client.send(JSON.stringify({ t: 'end', reason: 'opened again on another window' })); } catch { /* gone */ } l.client.close(); }
    l.client = conn;
    db.run('UPDATE support_sessions SET client_seen_at = ?, client_ip = ? WHERE id = ?', U.now(), clientIp(req), r.id);
    conn.on('message', (msg, binary) => {
      if (conn !== l.client) return;
      if (binary) { if (l.view && l.viewer) l.viewer.send(msg); return; }
      let m = null;
      try { m = JSON.parse(msg); } catch { /* forward */ }
      if (m?.t === 'hello') {
        const info = { host: String(m.host || '').slice(0, 80), user: String(m.user || '').slice(0, 80), os: String(m.os || '').slice(0, 120) };
        db.run('UPDATE support_sessions SET client_info = ? WHERE id = ?', JSON.stringify(info), r.id);
        if (l.viewer) startView(l, db.get('SELECT * FROM support_sessions WHERE id = ?', r.id));
        return;
      }
      if (m?.t === 'bye') { endSession(r.id, m.reason === 'stopped' ? 'the customer stopped sharing' : 'the customer closed Quick Support'); return; }
      if (m?.t === 'ready' && l.view && !l.view.connected) {
        l.view.connected = true;
        clearTimeout(l.view.timer);
        db.run('UPDATE screen_sessions SET connected_at = ? WHERE id = ?', U.now(), l.view.logId);
        db.run('UPDATE support_sessions SET connected_at = COALESCE(connected_at, ?) WHERE id = ?', U.now(), r.id);
        audit(r.tenant_id || providerId() || '', l.viewerEmail, 'support.connect', fmtCode(r.code), {});
      }
      if (m?.t === 'denied' && l.view) endView(l, 'declined by the customer');
      if (l.viewer) l.viewer.send(msg);
    });
    conn.on('close', () => {
      if (conn !== l.client) return;
      l.client = null;
      endView(l, 'the customer closed Quick Support');
      if (l.viewer) { l.viewer.send(JSON.stringify({ t: 'status', s: 'waiting', message: 'Quick Support was closed on the customer\'s computer. Waiting for them to open it again…' })); }
    });
  }

  function onViewer(req, socket, url) {
    const key = U.sha256(url.searchParams.get('token') || '');
    const tok = viewTokens.get(key);
    if (!tok || tok.expires < U.now()) return ws.reject(socket, 403, 'Forbidden');
    viewTokens.delete(key);
    const r = db.get('SELECT * FROM support_sessions WHERE id = ? AND ended_at IS NULL', tok.sessionId);
    if (!r) return ws.reject(socket, 410, 'Gone');
    const conn = ws.accept(req, socket);
    if (!conn) return;
    let l = live.get(r.id);
    if (!l) { l = { client: null, viewer: null, view: null }; live.set(r.id, l); }
    if (l.viewer) { l.viewer.send(JSON.stringify({ t: 'error', message: 'Someone else connected to this support session.' })); l.viewer.close(); endView(l, 'another technician connected'); if (l.client) l.client.send(JSON.stringify({ t: 'stop' })); }
    l.viewer = conn; l.viewerEmail = tok.email; l.viewerName = tok.name; l.viewerIp = clientIp(req);
    if (l.client) startView(l, r);
    else conn.send(JSON.stringify({ t: 'status', s: 'waiting', message: r.joined_at ? 'The customer entered the code. Waiting for them to open SBS Quick Support…' : `Waiting for the customer to go to the support page and enter ${fmtCode(r.code)}…` }));
    conn.on('message', (msg, binary) => {
      if (conn !== l.viewer || binary || msg.length > MAX_VIEWER_MSG || !l.view?.connected || !l.client) return;
      l.client.send(msg);
    });
    conn.on('close', () => {
      if (conn !== l.viewer) return;
      l.viewer = null;
      if (l.view) { l.client?.send(JSON.stringify({ t: 'stop' })); endView(l, 'closed by the technician'); }
    });
  }

  function onUpgrade(req, socket) {
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/api/support/client') { onClient(req, socket, url); return true; }
    if (url.pathname === '/api/support/viewer') { onViewer(req, socket, url); return true; }
    return false;
  }
  const sweeper = setInterval(() => {
    try { expire(); } catch { /* next time */ }
    const t = U.now();
    for (const [k, v] of viewTokens) if (v.expires < t) viewTokens.delete(k);
    for (const [ip, list] of attempts) if (!list.some((x) => t - x < 10 * 60_000)) attempts.delete(ip);
  }, 60_000);
  sweeper.unref();

  return { onUpgrade, quickSupportCmd, shutdown: () => { clearInterval(sweeper); for (const id of [...live.keys()]) endSession(id, 'server stopping'); } };
}

// The PowerShell part of SBS Quick Support. Runs as the person who opened it: writes the screen helper to a
// temporary folder, connects to the server, and starts the helper whenever the technician connects.
const QS_PS1 = String.raw`$ErrorActionPreference = 'Stop'
$Host.UI.RawUI.WindowTitle = 'SBS Quick Support'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$tech = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__TECH__'))
$dir = Join-Path $env:TEMP ('sbs-quick-support-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $dir -Force | Out-Null
$helper = Join-Path $dir 'meshgate-screen.ps1'
[IO.File]::WriteAllText($helper, [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__HELPER__')), (New-Object Text.UTF8Encoding $true))
try { (New-Object Net.WebClient).DownloadFile('__ORIGIN__/agent/logo.ico', (Join-Path $dir 'logo.ico')) } catch { }
Add-Type -ReferencedAssemblies System.Web.Extensions -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace SbsQuickSupport {
  public static class Relay {
    static ClientWebSocket ws;
    static readonly object sendLock = new object();
    static readonly object helperLock = new object();
    static Process proc;
    static TcpClient helperConn;
    static NetworkStream hs;
    static volatile bool stopping;
    static string helperPath;
    static volatile string result = "closed";
    static int generation;

    static void Send(byte[] data, WebSocketMessageType type) {
      lock (sendLock) {
        if (ws.State != WebSocketState.Open) return;
        ws.SendAsync(new ArraySegment<byte>(data), type, true, CancellationToken.None).Wait();
      }
    }
    public static void SendText(string s) { try { Send(Encoding.UTF8.GetBytes(s), WebSocketMessageType.Text); } catch { } }

    static void WriteFrame(byte type, byte[] payload) {
      byte[] b = new byte[5 + payload.Length];
      int len = IPAddress.HostToNetworkOrder(payload.Length + 1);
      Array.Copy(BitConverter.GetBytes(len), 0, b, 0, 4);
      b[4] = type;
      Array.Copy(payload, 0, b, 5, payload.Length);
      lock (helperLock) { if (hs != null) hs.Write(b, 0, b.Length); }
    }
    static void ReadExact(Stream s, byte[] buf, int n) {
      int off = 0;
      while (off < n) { int r = s.Read(buf, off, n - off); if (r <= 0) throw new IOException("closed"); off += r; }
    }

    static void StopHelper() {
      stopping = true;
      lock (helperLock) {
        try { if (helperConn != null) helperConn.Close(); } catch { }
        helperConn = null; hs = null;
      }
      try { if (proc != null && !proc.HasExited) proc.Kill(); } catch { }
      proc = null;
    }

    static void StartHelper(string viewerB64) {
      StopHelper();
      stopping = false;
      int my = Interlocked.Increment(ref generation);
      string secret = Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N");
      TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
      listener.Start();
      int port = ((IPEndPoint)listener.LocalEndpoint).Port;
      string ps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"WindowsPowerShell\v1.0\powershell.exe");
      ProcessStartInfo si = new ProcessStartInfo(ps, "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"" + helperPath + "\" -Port " + port + " -Secret " + secret + " -Viewer " + viewerB64 + " -Ask 1");
      si.UseShellExecute = false; si.CreateNoWindow = true;
      proc = Process.Start(si);
      Console.WriteLine("  Your technician wants to see your screen. Click Allow in the window that opens.");
      Thread t = new Thread(() => {
        TcpClient c = null;
        try {
          IAsyncResult ar = listener.BeginAcceptTcpClient(null, null);
          if (!ar.AsyncWaitHandle.WaitOne(60000)) { listener.Stop(); SendText("{\"t\":\"error\",\"message\":\"Screen sharing did not start on the customer's computer.\"}"); return; }
          c = listener.EndAcceptTcpClient(ar);
          listener.Stop();
          NetworkStream s = c.GetStream();
          byte[] head = new byte[4];
          ReadExact(s, head, 4);
          int len = IPAddress.NetworkToHostOrder(BitConverter.ToInt32(head, 0));
          if (len < 1 || len > 4096) throw new IOException("bad frame");
          byte[] body = new byte[len];
          ReadExact(s, body, len);
          if (body[0] != 3 || Encoding.ASCII.GetString(body, 1, len - 1) != secret) throw new IOException("bad secret");
          lock (helperLock) { helperConn = c; hs = s; }
          for (;;) {
            ReadExact(s, head, 4);
            len = IPAddress.NetworkToHostOrder(BitConverter.ToInt32(head, 0));
            if (len < 1 || len > 32 * 1024 * 1024) throw new IOException("bad frame");
            body = new byte[len];
            ReadExact(s, body, len);
            byte[] payload = new byte[len - 1];
            Array.Copy(body, 1, payload, 0, len - 1);
            if (body[0] == 1) Send(payload, WebSocketMessageType.Binary);
            else if (body[0] == 2) {
              string text = Encoding.UTF8.GetString(payload);
              Send(payload, WebSocketMessageType.Text);
              if (text.Contains("\"t\":\"ready\"")) Console.WriteLine("  Connected. " + "Your technician can now see and control your screen.");
              if (text.Contains("\"t\":\"denied\"")) Console.WriteLine("  You did not allow the connection.");
            }
          }
        } catch (Exception) {
          try { listener.Stop(); } catch { }
          if (my == generation && !stopping) {
            // The person clicked "Stop sharing" (or the helper closed): end the support session.
            Console.WriteLine("  Screen sharing stopped.");
            result = "stopped";
            SendText("{\"t\":\"bye\",\"reason\":\"stopped\"}");
            try { ws.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "stopped", CancellationToken.None).Wait(3000); } catch { }
          }
        }
      });
      t.IsBackground = true;
      t.Start();
    }

    public static string Run(string url, string helper, string hello) {
      helperPath = helper;
      ws = new ClientWebSocket();
      ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(20);
      ws.ConnectAsync(new Uri(url), CancellationToken.None).Wait();
      SendText(hello);
      JavaScriptSerializer json = new JavaScriptSerializer();
      byte[] buf = new byte[65536];
      try {
        while (ws.State == WebSocketState.Open) {
          MemoryStream ms = new MemoryStream();
          WebSocketReceiveResult r;
          do {
            r = ws.ReceiveAsync(new ArraySegment<byte>(buf), CancellationToken.None).Result;
            if (r.MessageType == WebSocketMessageType.Close) { StopHelper(); return result; }
            ms.Write(buf, 0, r.Count);
          } while (!r.EndOfMessage);
          if (r.MessageType != WebSocketMessageType.Text) continue;
          string text = Encoding.UTF8.GetString(ms.ToArray());
          string t = null;
          Dictionary<string, object> m = null;
          try { m = json.Deserialize<Dictionary<string, object>>(text); object v; if (m != null && m.TryGetValue("t", out v)) t = v as string; } catch { }
          if (t == "start") { object v; m.TryGetValue("viewer", out v); StartHelper((v as string) ?? ""); }
          else if (t == "stop") { StopHelper(); Console.WriteLine("  Your technician disconnected. Waiting..."); }
          else if (t == "end") { StopHelper(); object v; m.TryGetValue("reason", out v); Console.WriteLine("  The support session has ended" + (v != null ? " (" + v + ")" : "") + "."); return "ended"; }
          else { try { WriteFrame(2, Encoding.UTF8.GetBytes(text)); } catch { } }
        }
      } catch (Exception) { }
      StopHelper();
      return result;
    }
  }
}
'@
Clear-Host
Write-Host ''
Write-Host '  SBS Quick Support' -ForegroundColor Cyan
Write-Host '  -----------------'
Write-Host ('  Connected to your technician, ' + $tech + '.')
Write-Host '  They can see your screen only after you click Allow, and you can stop at any time.'
Write-Host '  Keep this window open during your support session. Close it to end the session.'
Write-Host ''
$os = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).Caption
$hello = '{"t":"hello","host":"' + $env:COMPUTERNAME + '","user":"' + ($env:USERNAME -replace '["\\]', '') + '","os":"' + ($os -replace '["\\]', '') + '"}'
try {
  $r = [SbsQuickSupport.Relay]::Run('__WSURL__', $helper, $hello)
  if ($r -eq 'closed') { Write-Host '  The connection to SBS was lost.' -ForegroundColor Yellow }
} catch {
  Write-Host ('  Could not connect to SBS: ' + $_.Exception.InnerException.Message + ' ' + $_.Exception.Message) -ForegroundColor Red
}
Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
Write-Host ''
Write-Host '  You can close this window.'
Start-Sleep -Seconds 8
`;

module.exports = { install, QS_PS1 };
