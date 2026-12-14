'use strict';
/*
 * Builds a per-customer Windows installer (.msi) with wixl from msitools
 * (apt install msitools). The MSI copies install.ps1, uninstall.ps1 and the
 * logo to C:\Program Files\SBS Command Center, then runs install.ps1 as
 * SYSTEM with the customer's enrollment key. Uninstalling it disconnects the PC.
 *
 * wixl's custom-action support differs between versions, so after building we
 * rewrite the two custom-action rows ourselves (msiinfo export + msibuild -i)
 * with exact Windows Installer type numbers.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');

// Custom action type bits (https://learn.microsoft.com/windows/win32/msi/custom-action-types)
const EXE_IN_DIRECTORY = 34;   // run an executable; Source is a Directory (working folder)
const CONTINUE = 0x40;         // ignore the exit code
const DEFERRED = 0x400;        // runs in the install script (can change the system)
const NO_IMPERSONATE = 0x800;  // as LocalSystem
const HIDE_TARGET = 0x2000;    // never write the command line (it holds the key) to the MSI log
const TYPE_INSTALL = EXE_IN_DIRECTORY | DEFERRED | NO_IMPERSONATE | HIDE_TARGET;
const TYPE_UNINSTALL = EXE_IN_DIRECTORY | CONTINUE | DEFERRED | NO_IMPERSONATE;

const run = (bin, args, opts = {}) => new Promise((resolve, reject) => {
  execFile(bin, args, { timeout: 60_000, maxBuffer: 8e6, ...opts }, (err, stdout, stderr) => {
    if (err) return reject(new Error(`${path.basename(bin)}: ${(String(stderr) || err.message).trim().slice(0, 400)}`));
    return resolve(String(stdout));
  });
});

// A stable GUID from any text (so a customer's installer keeps its UpgradeCode).
function guidFrom(text) {
  const h = crypto.createHash('sha256').update(text).digest('hex');
  return `{${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}}`.toUpperCase();
}
const xml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
// MSI "formatted" text: [ ] { } are special; our values never need them.
function plain(s, what) {
  if (/[[\]{}"\r\n\t]/.test(s)) throw new Error(`${what} contains characters an installer cannot carry`);
  return s;
}
// ProductVersion: 1.<months since 2026>.<minute of the month> (each field within MSI's limits).
function versionNow(d = new Date()) {
  const months = (d.getUTCFullYear() - 2026) * 12 + d.getUTCMonth() + 1;
  const minute = (d.getUTCDate() - 1) * 1440 + d.getUTCHours() * 60 + d.getUTCMinutes();
  return `1.${Math.min(255, Math.max(1, months))}.${minute}`;
}

function commands({ server, authKey }) {
  const ps = '"[System64Folder]WindowsPowerShell\\v1.0\\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass';
  return {
    // -Background: Windows allows one installation at a time, and install.ps1 installs Node.js and WireGuard (MSIs themselves).
    install: `${ps} -File "[INSTALLDIR]install.ps1" -Server "${plain(server, 'server address')}" -AuthKey "${plain(authKey, 'key')}" -LogFile "[CommonAppDataFolder]Meshgate\\install.log" -Background`,
    uninstall: `${ps} -File "[INSTALLDIR]uninstall.ps1"`,
  };
}

function wxs({ name, customer, version, upgradeCode }) {
  return `<?xml version="1.0" encoding="utf-8"?>
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
  <Product Id="*" Name="${xml(name)}" Language="1033" Version="${version}" Manufacturer="Small Business Solutions" UpgradeCode="${upgradeCode}">
    <Package InstallerVersion="500" Compressed="yes" InstallScope="perMachine" Platform="x64" Description="${xml(name)}" Comments="Connects this PC to SBS Command Center for ${xml(customer)}" />
    <Media Id="1" Cabinet="agent.cab" EmbedCab="yes" />
    <MajorUpgrade DowngradeErrorMessage="A newer SBS Command Center installer is already installed." />
    <Icon Id="logo.ico" SourceFile="logo.ico" />
    <Property Id="ARPPRODUCTICON" Value="logo.ico" />
    <Property Id="ARPNOMODIFY" Value="1" />
    <Property Id="ARPNOREPAIR" Value="1" />
    <Property Id="ARPURLINFOABOUT" Value="https://www.sbsva.com" />
    <Directory Id="TARGETDIR" Name="SourceDir">
      <Directory Id="ProgramFiles64Folder">
        <Directory Id="INSTALLDIR" Name="SBS Command Center">
          <Component Id="SetupFiles" Guid="${guidFrom(`${upgradeCode}/files`)}" Win64="yes">
            <File Id="install.ps1" Name="install.ps1" Source="install.ps1" KeyPath="yes" />
            <File Id="uninstall.ps1" Name="uninstall.ps1" Source="uninstall.ps1" />
            <File Id="logo.ico" Name="logo.ico" Source="logo.ico" />
          </Component>
        </Directory>
      </Directory>
    </Directory>
    <Feature Id="Agent" Title="SBS Command Center agent" Level="1">
      <ComponentRef Id="SetupFiles" />
    </Feature>
    <CustomAction Id="MG_Install" FileKey="install.ps1" ExeCommand="placeholder" Execute="deferred" Impersonate="no" Return="check" />
    <CustomAction Id="MG_Uninstall" FileKey="uninstall.ps1" ExeCommand="placeholder" Execute="deferred" Impersonate="no" Return="ignore" />
    <InstallExecuteSequence>
      <Custom Action="MG_Install" After="InstallFiles">NOT Installed AND NOT REMOVE</Custom>
      <Custom Action="MG_Uninstall" Before="RemoveFiles">REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE</Custom>
    </InstallExecuteSequence>
  </Product>
</Wix>
`;
}

// Rewrite rows of an exported .idt table (keeps wixl's header lines and other rows).
function patchIdt(text, rows) {
  const lines = text.replace(/\r\n/g, '\n').split('\n').filter((l, i) => l !== '' || i < 3);
  const head = lines.slice(0, 3);
  const cols = head[0].split('\t').length;
  const body = lines.slice(3).filter((l) => !Object.keys(rows).includes(l.split('\t')[0]));
  for (const cells of Object.values(rows)) {
    const row = [...cells]; while (row.length < cols) row.push('');
    body.push(row.slice(0, cols).join('\t'));
  }
  return `${[...head, ...body].join('\r\n')}\r\n`;
}

// Free sequence numbers: install right after InstallFiles, uninstall right before RemoveFiles.
function placeActions(seqIdt) {
  const rows = seqIdt.replace(/\r/g, '').split('\n').slice(3).filter(Boolean).map((l) => l.split('\t'))
    .filter((r) => !r[0].startsWith('MG_')).map((r) => ({ action: r[0], n: +r[2] }));
  const at = (a) => { const r = rows.find((x) => x.action === a); if (!r) throw new Error(`the installer has no ${a} step`); return r.n; };
  const used = new Set(rows.map((r) => r.n));
  const between = (lo, hi) => {
    const next = Math.min(hi, ...rows.map((r) => r.n).filter((n) => n > lo));
    for (let n = lo + 1; n < next; n++) if (!used.has(n)) return n;
    throw new Error(`no free step between ${lo} and ${next}`);
  };
  const removeFiles = at('RemoveFiles');
  const prev = Math.max(at('InstallInitialize'), ...rows.map((r) => r.n).filter((n) => n < removeFiles));
  return { install: between(at('InstallFiles'), at('InstallFinalize')), uninstall: between(prev, removeFiles) };
}

async function buildMsi(opts) {
  const { tools = {}, server, authKey, customer, files } = opts;
  const wixl = tools.wixl || 'wixl', msiinfo = tools.msiinfo || 'msiinfo', msibuild = tools.msibuild || 'msibuild';
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mg-msi-'));
  try {
    for (const [name, src] of Object.entries(files)) fs.copyFileSync(src, path.join(dir, name));
    const name = `SBS Command Center Agent (${customer})`.slice(0, 100);
    fs.writeFileSync(path.join(dir, 'product.wxs'), wxs({ name, customer, version: opts.version || versionNow(), upgradeCode: opts.upgradeCode || guidFrom(customer) }));
    const out = path.join(dir, 'out.msi');
    await run(wixl, ['-a', 'x64', '-o', out, 'product.wxs'], { cwd: dir });
    const cmd = commands({ server, authKey });
    // Exact custom actions, whatever wixl wrote.
    const ca = patchIdt(await run(msiinfo, ['export', out, 'CustomAction'], { cwd: dir }), {
      MG_Install: ['MG_Install', String(TYPE_INSTALL), 'INSTALLDIR', cmd.install],
      MG_Uninstall: ['MG_Uninstall', String(TYPE_UNINSTALL), 'INSTALLDIR', cmd.uninstall],
    });
    fs.writeFileSync(path.join(dir, 'CustomAction.idt'), ca);
    // Exact place in the install script, too (wixl versions differ in where Before/After lands).
    const seqIdt = await run(msiinfo, ['export', out, 'InstallExecuteSequence'], { cwd: dir });
    const seq = placeActions(seqIdt);
    fs.writeFileSync(path.join(dir, 'InstallExecuteSequence.idt'), patchIdt(seqIdt, {
      MG_Install: ['MG_Install', 'NOT Installed AND NOT REMOVE', String(seq.install)],
      MG_Uninstall: ['MG_Uninstall', 'REMOVE="ALL" AND NOT UPGRADINGPRODUCTCODE', String(seq.uninstall)],
    }));
    for (const t of ['CustomAction', 'InstallExecuteSequence']) await run(msibuild, [out, '-i', path.join(dir, `${t}.idt`)], { cwd: dir });
    return fs.readFileSync(out);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

module.exports = { buildMsi, commands, patchIdt, placeActions, guidFrom, versionNow, TYPE_INSTALL, TYPE_UNINSTALL };
