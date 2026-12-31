'use strict';
/*
 * Software repository: installers for every customer (global) or for one customer, installed on Windows devices
 * through the agent (as a PowerShell script run, so it shows in Automation's run history too).
 *
 * Sources: an uploaded file (MSI, EXE, MSIX, PowerShell script or ZIP), a download link from the vendor,
 * or a winget package. Uploaded files are kept on disk next to the database (software/), checked by SHA-256
 * on the device after download. A device downloads with a token made for that install, valid 24 hours.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

const KINDS = ['msi', 'exe', 'msix', 'ps1', 'zip', 'winget'];
const SOURCES = ['upload', 'url', 'winget'];
const MAX_FILE = 4 * 1024 ** 3; // 4 GB
const TOKEN_MS = 24 * 3600_000;
const DEFAULT_ARGS = { msi: '/qn /norestart', exe: '', msix: '', ps1: '', zip: '', winget: '' };
const kindOf = (name) => { const m = /\.(msi|exe|msix|msixbundle|appx|appxbundle|ps1|zip)$/i.exec(name || ''); if (!m) return null; const e = m[1].toLowerCase(); return /^(msix|msixbundle|appx|appxbundle)$/.test(e) ? 'msix' : e; };
const psq = (s) => `'${String(s ?? '').replace(/'/g, "''")}'`; // a PowerShell single-quoted string

// The PowerShell that installs (or uninstalls) a package. Runs as SYSTEM through the agent.
function buildScript(pkg, { action = 'install', downloadUrl } = {}) {
  const L = [
    "$ErrorActionPreference = 'Stop'",
    "$ProgressPreference = 'SilentlyContinue'",
    '[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12',
    `$name = ${psq(`${pkg.name}${pkg.version ? ` ${pkg.version}` : ''}`)}`,
    '$code = 0',
  ];
  const winget = [
    '$w = (Get-Command winget.exe -ErrorAction SilentlyContinue).Source',
    "if (-not $w) { $w = Get-ChildItem \"$env:ProgramFiles\\WindowsApps\\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\\winget.exe\" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName }",
    "if (-not $w) { Write-Output 'winget is not installed on this computer (it comes with the App Installer from the Microsoft Store).'; exit 1 }",
  ];
  const finish = [
    'if ($code -eq 3010 -or $code -eq 1641) { Write-Output "Done: $name. Restart the computer to finish."; exit 0 }',
    `if ($code -eq 0) { Write-Output "Done: $name ${action === 'install' ? 'is installed' : 'is uninstalled'}." } else { Write-Output "The ${action === 'install' ? 'installer' : 'uninstaller'} ended with code $code." }`,
    'exit $code',
  ];

  if (action === 'uninstall') {
    if (pkg.source === 'winget') {
      L.push(...winget, `Write-Output "Uninstalling $name with winget..."`,
        `& $w uninstall --id ${psq(pkg.winget_id)} -e --silent --accept-source-agreements --disable-interactivity 2>&1 | Where-Object { $_ -notmatch '^\\s*[-\\\\|/]\\s*$' } | ForEach-Object { Write-Output $_ }`,
        '$code = $LASTEXITCODE');
    } else {
      L.push(`Write-Output "Uninstalling $name..."`, `$p = Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', ${psq(pkg.uninstall_cmd)}) -Wait -PassThru -WindowStyle Hidden`, '$code = $p.ExitCode');
    }
    return [...L, ...finish].join('\r\n');
  }

  if (pkg.source === 'winget') {
    L.push(...winget, `Write-Output "Installing $name with winget..."`,
      `$a = @('install', '--id', ${psq(pkg.winget_id)}, '-e', '--silent', '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity', '--scope', 'machine')`,
      ...(pkg.version ? [`$a += @('--version', ${psq(pkg.version)})`] : []),
      ...(pkg.install_args ? [`$a += @('--override', ${psq(pkg.install_args)})`] : []),
      "& $w @a 2>&1 | Where-Object { $_ -notmatch '^\\s*[-\\\\|/]\\s*$' } | ForEach-Object { Write-Output $_ }",
      '$code = $LASTEXITCODE',
      // Already installed / no newer version: not a failure.
      "if ($code -eq -1978335189 -or $code -eq -1978335135) { Write-Output 'Already installed.'; $code = 0 }",
      // winget couldn't install for the whole machine: try without the scope.
      "if ($code -eq -1978335216) { $a = $a | Where-Object { $_ -ne '--scope' -and $_ -ne 'machine' }; & $w @a 2>&1 | ForEach-Object { Write-Output $_ }; $code = $LASTEXITCODE }");
    return [...L, ...finish].join('\r\n');
  }

  const file = pkg.source === 'url' ? (decodeURIComponent((pkg.url.split('?')[0].split('/').pop()) || '') || `installer.${pkg.kind}`) : pkg.file_name;
  L.push(
    `$work = Join-Path $env:ProgramData ${psq(`Meshgate\\software\\${pkg.id}-${Date.now().toString(36)}`)}`,
    'New-Item -ItemType Directory -Force -Path $work | Out-Null',
    `$file = Join-Path $work ${psq(file.replace(/[\\/:*?"<>|]/g, '_'))}`,
    'try {',
    '  Write-Output "Downloading $name..."',
    `  Invoke-WebRequest -UseBasicParsing -Uri ${psq(pkg.source === 'url' ? pkg.url : downloadUrl)} -OutFile $file`,
  );
  if (pkg.sha256) {
    L.push('  $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash',
      `  if ($hash -ne ${psq(pkg.sha256.toUpperCase())}) { Write-Output "The download didn't match the repository's checksum (got $hash). Not installing."; exit 2 }`);
  }
  L.push('  Write-Output "Installing $name..."');
  const args = pkg.install_args || '';
  switch (pkg.kind) {
    case 'msi':
      L.push(`  $p = Start-Process -FilePath 'msiexec.exe' -ArgumentList ('/i "' + $file + '" ' + ${psq(args)} + ' /l*v "' + $work + '\\install.log"') -Wait -PassThru -WindowStyle Hidden`,
        '  $code = $p.ExitCode',
        "  if ($code -ne 0 -and $code -ne 3010 -and $code -ne 1641 -and (Test-Path \"$work\\install.log\")) { Get-Content \"$work\\install.log\" -Tail 25 | ForEach-Object { Write-Output $_ } }");
      break;
    case 'exe':
      L.push(args ? `  $p = Start-Process -FilePath $file -ArgumentList ${psq(args)} -Wait -PassThru -WindowStyle Hidden` : '  $p = Start-Process -FilePath $file -Wait -PassThru -WindowStyle Hidden', '  $code = $p.ExitCode');
      break;
    case 'msix':
      L.push('  Add-AppxProvisionedPackage -Online -PackagePath $file -SkipLicense | Out-Null', '  $code = 0');
      break;
    case 'ps1':
      L.push(`  & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $file ${args}`, '  $code = $LASTEXITCODE');
      break;
    case 'zip':
      L.push('  $dir = Join-Path $work "files"', '  Expand-Archive -LiteralPath $file -DestinationPath $dir -Force', '  Push-Location $dir',
        `  $p = Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', ${psq(pkg.install_cmd)}) -WorkingDirectory $dir -Wait -PassThru -WindowStyle Hidden`, '  $code = $p.ExitCode', '  Pop-Location');
      break;
    default: throw new Error('unknown installer type');
  }
  L.push('} finally {', '  Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue', '}');
  return [...L, ...finish].join('\r\n');
}

function install(deps) {
  const { route, db, cfg, requireUser, providerId, providerRole, HttpError, bad, audit, U, automation } = deps;
  const dir = cfg.softwareDir || (cfg.dbPath === ':memory:' ? path.join(os.tmpdir(), `meshgate-software-${process.pid}-${crypto.randomBytes(4).toString('hex')}`) : path.join(path.dirname(path.resolve(cfg.dbPath)), 'software'));
  fs.mkdirSync(dir, { recursive: true, mode: 0o750 });
  const fileOf = (id) => path.join(dir, id.replace(/[^\w-]/g, ''));
  const str = (v, n) => String(v ?? '').slice(0, n);
  const isTech = (u) => !!u.is_superadmin || !!providerRole(u);
  const requireTech = (req) => { const u = requireUser(req); if (!isTech(u)) throw new HttpError(403, 'only technicians manage software'); return u; };
  const who = (u) => u.name || u.email;
  const tenantName = (tid) => (tid ? db.get('SELECT name FROM tenants WHERE id = ?', tid)?.name || '' : '');
  const getPkg = (id) => { const p = db.get('SELECT * FROM software_packages WHERE id = ?', id); if (!p) throw new HttpError(404, 'package not found'); return p; };
  const ready = (p) => (p.source === 'upload' ? !!p.sha256 : p.source === 'url' ? !!p.url : !!p.winget_id);

  function stats(id) {
    return db.get(`SELECT COUNT(*) AS runs, SUM(r.status = 'success') AS ok, SUM(r.status IN ('failed','timeout','error')) AS failed, SUM(r.status IN ('queued','sent','running')) AS pending, MAX(i.created_at) AS last
      FROM software_installs i JOIN script_runs r ON r.batch_id = i.batch_id WHERE i.package_id = ? AND i.action = 'install'`, id);
  }
  function pub(p) {
    const s = stats(p.id);
    return {
      // Who can use it: SBS only (your own computers), Customer only (one customer's), Everyone (every customer's).
      id: p.id, tenantId: p.tenant_id, customer: tenantName(p.tenant_id), useBy: !p.tenant_id ? 'everyone' : p.tenant_id === providerId() ? 'sbs' : 'customer', name: p.name, version: p.version, vendor: p.vendor, description: p.description, category: p.category,
      source: p.source, kind: p.kind, fileName: p.file_name, size: p.size, sha256: p.sha256, url: p.url, wingetId: p.winget_id, installArgs: p.install_args, installCmd: p.install_cmd,
      uninstallCmd: p.uninstall_cmd, timeout: p.timeout_min, ready: ready(p), canUninstall: p.source === 'winget' || !!p.uninstall_cmd,
      createdBy: p.created_by, createdAt: p.created_at, updatedAt: p.updated_at,
      installs: { runs: s.runs || 0, ok: s.ok || 0, failed: s.failed || 0, pending: s.pending || 0, last: s.last || null },
    };
  }

  function readPkg(b, cur) {
    const g = (k, ck) => (b[k] !== undefined ? b[k] : cur ? cur[ck] : undefined);
    const name = str(g('name', 'name'), 120).trim();
    if (!name) throw bad('give the package a name');
    let tenantId = g('tenantId', 'tenant_id') || null;
    if (b.useBy !== undefined) {
      if (!['sbs', 'customer', 'everyone'].includes(b.useBy)) throw bad('choose SBS only, Customer only or Everyone');
      if (b.useBy === 'everyone') tenantId = null;
      else if (b.useBy === 'sbs') tenantId = providerId() || null;
      else if (!tenantId || tenantId === providerId()) throw bad('choose the customer who can use it');
    }
    if (tenantId && !db.get('SELECT 1 FROM tenants WHERE id = ?', String(tenantId))) throw bad('unknown customer');
    const source = SOURCES.includes(g('source', 'source')) ? g('source', 'source') : 'upload';
    let kind = source === 'winget' ? 'winget' : String(g('kind', 'kind') || '').toLowerCase();
    if (source === 'url' && !kind) kind = kindOf(String(g('url', 'url') || '').split('?')[0]) || '';
    const fileKinds = KINDS.filter((k) => k !== 'winget');
    // An upload's type comes from its file (it may not be uploaded yet); a link needs one.
    if (source === 'url' && !fileKinds.includes(kind)) throw bad('choose the installer type (MSI, EXE, MSIX, PowerShell or ZIP)');
    if (source === 'upload' && kind && !fileKinds.includes(kind)) throw bad('unknown installer type');
    const url = str(g('url', 'url'), 2000).trim();
    if (source === 'url' && !/^https?:\/\/[^\s'"]+$/i.test(url)) throw bad('enter the download link (https://…)');
    const wingetId = str(g('wingetId', 'winget_id'), 200).trim();
    if (source === 'winget' && !/^[\w.+-]+$/.test(wingetId)) throw bad('enter the winget package ID, e.g. Google.Chrome');
    const sha = str(g('sha256', 'sha256'), 64).trim().toLowerCase();
    if (source === 'url' && sha && !/^[0-9a-f]{64}$/.test(sha)) throw bad('the SHA-256 checksum is 64 hexadecimal characters');
    const installCmd = str(g('installCmd', 'install_cmd'), 1000).trim();
    if (kind === 'zip' && !installCmd && (source === 'url' || cur?.file_name)) throw bad('for a ZIP, enter the command to run inside it (e.g. setup.exe /quiet)');
    const timeout = Math.max(1, Math.min(240, Number(g('timeout', 'timeout_min')) || 30));
    return {
      name, tenantId, source, kind: kind || null, url: source === 'url' ? url : '', wingetId: source === 'winget' ? wingetId : '',
      sha256: source === 'url' ? sha : cur?.sha256 || '', version: str(g('version', 'version'), 60).trim(), vendor: str(g('vendor', 'vendor'), 100).trim(),
      category: str(g('category', 'category'), 60).trim(), description: str(g('description', 'description'), 2000),
      installArgs: str(g('installArgs', 'install_args') ?? (cur ? undefined : DEFAULT_ARGS[kind] || ''), 1000), installCmd,
      uninstallCmd: str(g('uninstallCmd', 'uninstall_cmd'), 1000).trim(), timeout,
    };
  }

  // ---------- list / create / edit / delete ----------
  route('GET', '/api/software', ({ req, url }) => {
    requireTech(req);
    const scope = url.searchParams.get('scope') || 'all';
    const rows = scope === 'all' ? db.all('SELECT * FROM software_packages ORDER BY lower(name), version')
      : scope === 'global' ? db.all('SELECT * FROM software_packages WHERE tenant_id IS NULL ORDER BY lower(name), version')
        : db.all(`SELECT * FROM software_packages WHERE tenant_id = ? ${url.searchParams.get('include') === 'global' ? 'OR tenant_id IS NULL' : ''} ORDER BY lower(name), version`, scope);
    return {
      packages: rows.map(pub), defaults: DEFAULT_ARGS,
      storage: db.get("SELECT COALESCE(SUM(size), 0) AS bytes, COUNT(*) AS files FROM software_packages WHERE source = 'upload' AND sha256 != ''"),
      categories: db.all("SELECT DISTINCT category FROM software_packages WHERE category != '' ORDER BY category").map((r) => r.category),
    };
  });
  // ---------- bundles: several packages installed together, in order ----------
  const getBundle = (id) => { const b = db.get('SELECT * FROM sw_bundles WHERE id = ?', id); if (!b) throw new HttpError(404, 'bundle not found'); return b; };
  const bundleItems = (id) => db.all('SELECT p.* FROM sw_bundle_items i JOIN software_packages p ON p.id = i.package_id WHERE i.bundle_id = ? ORDER BY i.position', id);
  const pubBundle = (b) => {
    const items = bundleItems(b.id);
    return { id: b.id, name: b.name, description: b.description, tenantId: b.tenant_id, customer: tenantName(b.tenant_id), useBy: !b.tenant_id ? 'everyone' : b.tenant_id === providerId() ? 'sbs' : 'customer',
      packages: items.map((p) => ({ id: p.id, name: p.name, version: p.version, ready: ready(p), kind: p.kind, source: p.source })), ready: items.length > 0 && items.every(ready), createdBy: b.created_by, updatedAt: b.updated_at };
  };
  function readBundle(body, cur) {
    const name = str(body.name ?? cur?.name, 120).trim();
    if (!name) throw bad('give the bundle a name, e.g. New workstation');
    let tenantId = cur ? cur.tenant_id : null;
    if (body.useBy !== undefined) tenantId = body.useBy === 'sbs' ? providerId() : body.useBy === 'customer' ? String(body.tenantId || '') : null;
    if (tenantId && !db.get('SELECT 1 FROM tenants WHERE id = ?', tenantId)) throw bad('choose the customer');
    const ids = body.packageIds !== undefined ? [...new Set((Array.isArray(body.packageIds) ? body.packageIds : []).map(String))] : bundleItems(cur.id).map((p) => p.id);
    if (!ids.length) throw bad('add at least one program');
    if (ids.length > 50) throw bad('up to 50 programs in a bundle');
    for (const id of ids) {
      const p = db.get('SELECT tenant_id, name FROM software_packages WHERE id = ?', id);
      if (!p) throw bad('one of those programs is no longer in the repository');
      if (p.tenant_id && p.tenant_id !== tenantId) throw bad(`${p.name} is only for ${tenantName(p.tenant_id)}: it can't go in this bundle`);
    }
    return { name, description: str(body.description ?? cur?.description ?? '', 300), tenantId, ids };
  }
  const saveItems = (id, ids) => { db.run('DELETE FROM sw_bundle_items WHERE bundle_id = ?', id); ids.forEach((pid, i) => db.run('INSERT INTO sw_bundle_items (bundle_id, package_id, position) VALUES (?,?,?)', id, pid, i)); };
  route('GET', '/api/software/bundles', ({ req, url }) => {
    requireTech(req);
    const scope = url.searchParams.get('scope');
    const rows = scope && scope !== 'all' ? db.all('SELECT * FROM sw_bundles WHERE tenant_id IS NULL OR tenant_id = ? ORDER BY name COLLATE NOCASE', scope) : db.all('SELECT * FROM sw_bundles ORDER BY name COLLATE NOCASE');
    return { bundles: rows.map(pubBundle) };
  });
  route('POST', '/api/software/bundles', ({ req, body }) => {
    const u = requireTech(req);
    const v = readBundle(body, null), id = U.id('swb');
    db.tx(() => {
      db.run('INSERT INTO sw_bundles (id, name, description, tenant_id, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?)', id, v.name, v.description, v.tenantId, who(u), U.now(), U.now());
      saveItems(id, v.ids);
    });
    audit(v.tenantId || providerId() || null, u.email, 'software.bundle', v.name, `created: ${v.ids.length} programs`);
    return pubBundle(getBundle(id));
  });
  route('PATCH', '/api/software/bundles/:id', ({ req, p, body }) => {
    const u = requireTech(req);
    const cur = getBundle(p.id);
    const v = readBundle(body, cur);
    db.tx(() => {
      db.run('UPDATE sw_bundles SET name = ?, description = ?, tenant_id = ?, updated_at = ? WHERE id = ?', v.name, v.description, v.tenantId, U.now(), cur.id);
      saveItems(cur.id, v.ids);
    });
    audit(v.tenantId || providerId() || null, u.email, 'software.bundle', v.name, 'changed');
    return pubBundle(getBundle(cur.id));
  });
  route('DELETE', '/api/software/bundles/:id', ({ req, p }) => {
    const u = requireTech(req);
    const cur = getBundle(p.id);
    db.run('DELETE FROM sw_bundles WHERE id = ?', cur.id);
    audit(cur.tenant_id || providerId() || null, u.email, 'software.bundle', cur.name, 'deleted');
    return { ok: true };
  });
  // Install every program in the bundle, in order (each device runs them one after another).
  route('POST', '/api/software/bundles/:id/deploy', ({ req, p, body }) => {
    const u = requireTech(req);
    const b = getBundle(p.id);
    const items = bundleItems(b.id);
    if (!items.length) throw bad('the bundle is empty');
    const notReady = items.filter((x) => !ready(x));
    if (notReady.length) throw bad(`upload the installer first: ${notReady.map((x) => x.name).join(', ')}`);
    let targets = body.targets;
    if (b.tenant_id) { // a customer's bundle only goes to that customer's devices
      const t = automation.readTargets(body.targets);
      targets = t.all ? { tenantIds: [b.tenant_id] } : { tenantIds: t.tenantIds.filter((x) => x === b.tenant_id), nodeIds: t.nodeIds.filter((n) => db.get('SELECT 1 FROM nodes WHERE id = ? AND tenant_id = ?', n, b.tenant_id)) };
      if (!targets.tenantIds.length && !targets.nodeIds?.length) throw bad(`this bundle is for ${tenantName(b.tenant_id)} and can only be installed on its devices`);
    }
    const done = [], skipped = [];
    for (const pkg of items) {
      try { const r = deploy(req, u, pkg, 'install', targets); done.push({ name: pkg.name, runs: r.runs }); } catch (e) { skipped.push({ name: pkg.name, why: e.message }); }
    }
    if (!done.length) throw bad(skipped[0]?.why || 'nothing to install');
    audit(b.tenant_id || providerId() || null, u.email, 'software.bundle_install', b.name, { programs: done.length, devices: Math.max(...done.map((x) => x.runs)) });
    return { installed: done, skipped, devices: Math.max(...done.map((x) => x.runs)) };
  });

  route('GET', '/api/software/:id', ({ req, p }) => { requireTech(req); return pub(getPkg(p.id)); });
  route('POST', '/api/software', ({ req, body }) => {
    const u = requireTech(req);
    const v = readPkg(body);
    const id = U.id('swp'), now = U.now();
    db.run(`INSERT INTO software_packages (id, tenant_id, name, version, vendor, category, description, source, kind, url, winget_id, sha256, install_args, install_cmd, uninstall_cmd, timeout_min, created_by, created_at, updated_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, v.tenantId, v.name, v.version, v.vendor, v.category, v.description, v.source, v.kind, v.url, v.wingetId, v.sha256, v.installArgs, v.installCmd, v.uninstallCmd, v.timeout, who(u), now, now);
    audit(v.tenantId || providerId() || null, u.email, 'software.create', v.name);
    return pub(getPkg(id));
  });
  route('PATCH', '/api/software/:id', ({ req, p, body }) => {
    const u = requireTech(req);
    const cur = getPkg(p.id);
    const v = readPkg({ ...body, source: cur.source }, cur);
    db.run(`UPDATE software_packages SET tenant_id = ?, name = ?, version = ?, vendor = ?, category = ?, description = ?, kind = ?, url = ?, winget_id = ?, sha256 = ?, install_args = ?, install_cmd = ?, uninstall_cmd = ?, timeout_min = ?, updated_at = ? WHERE id = ?`,
      v.tenantId, v.name, v.version, v.vendor, v.category, v.description, v.kind, v.url, v.wingetId, v.sha256, v.installArgs, v.installCmd, v.uninstallCmd, v.timeout, U.now(), cur.id);
    audit(v.tenantId || providerId() || null, u.email, 'software.update', v.name);
    return pub(getPkg(cur.id));
  });
  route('DELETE', '/api/software/:id', ({ req, p }) => {
    const u = requireTech(req);
    const cur = getPkg(p.id);
    db.run('DELETE FROM software_packages WHERE id = ?', cur.id);
    fs.rmSync(fileOf(cur.id), { force: true });
    audit(cur.tenant_id || providerId() || null, u.email, 'software.delete', cur.name);
    return { ok: true };
  });

  // ---------- the installer file (streamed, not JSON) ----------
  route('PUT', '/api/software/:id/file', async ({ req, p, url }) => {
    const u = requireTech(req);
    const cur = getPkg(p.id);
    if (cur.source !== 'upload') throw bad('this package downloads from a link or winget — there is no file to upload');
    const name = str(url.searchParams.get('name'), 200).replace(/[\\/:*?"<>|\x00-\x1f]/g, '_').trim();
    const kind = kindOf(name);
    if (!kind) throw bad('upload an .msi, .exe, .msix, .ps1 or .zip file');
    const declared = Number(req.headers['content-length'] || 0);
    if (declared > MAX_FILE) throw new HttpError(413, 'files can be up to 4 GB');
    const tmp = `${fileOf(cur.id)}.part-${crypto.randomBytes(4).toString('hex')}`;
    const hash = crypto.createHash('sha256');
    let size = 0;
    try {
      await new Promise((resolve, reject) => {
        const out = fs.createWriteStream(tmp, { mode: 0o640 });
        req.on('data', (c) => { size += c.length; if (size > MAX_FILE) { req.destroy(); out.destroy(); reject(new HttpError(413, 'files can be up to 4 GB')); return; } hash.update(c); if (!out.write(c)) { req.pause(); out.once('drain', () => req.resume()); } });
        req.on('end', () => out.end());
        req.on('error', reject); out.on('error', reject);
        out.on('finish', resolve);
      });
      if (!size) throw bad('the file is empty');
      fs.renameSync(tmp, fileOf(cur.id));
    } catch (e) { fs.rmSync(tmp, { force: true }); throw e; }
    const sha = hash.digest('hex');
    const args = cur.install_args && (cur.kind === kind || !cur.kind) ? cur.install_args : DEFAULT_ARGS[kind];
    db.run('UPDATE software_packages SET kind = ?, file_name = ?, size = ?, sha256 = ?, install_args = ?, updated_at = ? WHERE id = ?', kind, name, size, sha, args, U.now(), cur.id);
    audit(cur.tenant_id || providerId() || null, u.email, 'software.upload', `${cur.name}: ${name}`);
    return pub(getPkg(cur.id));
  }, { raw: true });
  route('GET', '/api/software/:id/file', ({ req, res, p }) => {
    requireTech(req);
    const cur = getPkg(p.id);
    if (!cur.sha256 || cur.source !== 'upload') throw new HttpError(404, 'no file');
    return sendFile(res, cur);
  });
  function sendFile(res, pkg) {
    const f = fileOf(pkg.id);
    if (!fs.existsSync(f)) throw new HttpError(404, 'the file is missing on the server');
    res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': fs.statSync(f).size, 'x-content-type-options': 'nosniff', 'cache-control': 'no-store',
      'content-disposition': `attachment; filename="${pkg.file_name.replace(/[^\x20-\x7e]/g, '_').replace(/"/g, '')}"` });
    fs.createReadStream(f).pipe(res);
    return undefined;
  }
  // What the device's install script downloads from: no sign-in, a token made for that install.
  route('GET', '/api/software/dl/:token', ({ res, p }) => {
    const t = db.get('SELECT * FROM software_tokens WHERE token_hash = ?', U.sha256(p.token));
    if (!t || t.expires_at < U.now() || t.uses >= t.max_uses) throw new HttpError(404, 'this download link has expired');
    db.run('UPDATE software_tokens SET uses = uses + 1 WHERE token_hash = ?', t.token_hash);
    return sendFile(res, getPkg(t.package_id));
  });

  // ---------- install / uninstall on devices ----------
  route('POST', '/api/software/:id/deploy', ({ req, p, body }) => deploy(req, requireTech(req), getPkg(p.id), body.action === 'uninstall' ? 'uninstall' : 'install', body.targets));
  function deploy(req, u, pkg, action, targetsIn) {
    if (!ready(pkg)) throw bad('upload the installer file first');
    if (action === 'uninstall' && pkg.source !== 'winget' && !pkg.uninstall_cmd) throw bad('add an uninstall command to this package first');
    let targets = automation.readTargets(targetsIn);
    // A customer's package only goes to that customer's devices.
    if (pkg.tenant_id) {
      if (targets.all) targets = { tenantIds: [pkg.tenant_id], nodeIds: [] };
      targets = { tenantIds: targets.tenantIds.filter((t) => t === pkg.tenant_id), nodeIds: targets.nodeIds.filter((n) => db.get('SELECT 1 FROM nodes WHERE id = ? AND tenant_id = ?', n, pkg.tenant_id)) };
      if (!targets.tenantIds.length && !targets.nodeIds.length) throw bad(`this package belongs to ${tenantName(pkg.tenant_id)} and can only be installed on its devices`);
    }
    const devices = automation.resolve(targets).filter((d) => /windows/i.test(d.os));
    if (!devices.length) throw bad('no Windows devices with the agent there');
    let downloadUrl = null;
    if (pkg.source === 'upload' && action === 'install') {
      const token = crypto.randomBytes(24).toString('base64url');
      const base = cfg.publicUrl || `${req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http'}://${req.headers.host}`;
      db.run('INSERT INTO software_tokens (token_hash, package_id, expires_at, max_uses, uses) VALUES (?,?,?,?,0)', U.sha256(token), pkg.id, U.now() + TOKEN_MS, devices.length * 3 + 2);
      db.run('DELETE FROM software_tokens WHERE expires_at < ?', U.now());
      downloadUrl = `${base}/api/software/dl/${token}`;
    }
    const script = { id: null, name: `${action === 'install' ? 'Install' : 'Uninstall'}: ${pkg.name}${pkg.version ? ` ${pkg.version}` : ''}`, shell: 'powershell', body: buildScript(pkg, { action, downloadUrl }), timeout_min: pkg.timeout_min };
    const out = automation.queue(script, { nodeIds: devices.map((d) => d.id), tenantIds: [] }, who(u), null, '');
    db.run('INSERT INTO software_installs (id, package_id, package_name, action, batch_id, requested_by, created_at) VALUES (?,?,?,?,?,?,?)', U.id('swi'), pkg.id, script.name, action, out.batchId, who(u), U.now());
    audit(pkg.tenant_id || providerId() || null, u.email, `software.${action}`, pkg.name, { devices: out.runs });
    return { ...out, devices: devices.length };
  }
  // Where a package was installed, newest first, with each device's result.
  route('GET', '/api/software/:id/installs', ({ req, p }) => {
    requireTech(req);
    const pkg = getPkg(p.id);
    return {
      runs: db.all(`SELECT r.id, r.node_id, r.node_name, r.status, r.exit_code, r.message, r.created_at, r.finished_at, i.action, i.requested_by, t.name AS customer
        FROM software_installs i JOIN script_runs r ON r.batch_id = i.batch_id JOIN tenants t ON t.id = r.tenant_id WHERE i.package_id = ? ORDER BY r.created_at DESC LIMIT 500`, pkg.id)
        .map((r) => ({ id: r.id, nodeId: r.node_id, device: r.node_name, customer: r.customer, action: r.action, status: r.status, exitCode: r.exit_code, message: r.message, by: r.requested_by, at: r.created_at, finishedAt: r.finished_at })),
    };
  });
  // The packages a device can get (its customer's and the global ones), for the device's Install software button.
  route('GET', '/api/software/for-node/:nid', ({ req, p }) => {
    requireTech(req);
    const n = db.get('SELECT id, tenant_id, os FROM nodes WHERE id = ?', p.nid);
    if (!n) throw new HttpError(404, 'device not found');
    return { windows: /windows/i.test(n.os || ''), packages: db.all('SELECT * FROM software_packages WHERE tenant_id IS NULL OR tenant_id = ? ORDER BY lower(name), version', n.tenant_id).map(pub).filter((x) => x.ready) };
  });
}

module.exports = { install, buildScript, kindOf };
