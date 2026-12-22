#!/usr/bin/env node
'use strict';
// Stands in for Windows Update + winget in tests. State (what is installed) lives in FAKE_PATCH_STATE.
const fs = require('node:fs');
const file = process.env.FAKE_PATCH_STATE;
const st = (() => { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return { installed: [] }; } })();
const OS = [
  { key: 'upd-sec-1', title: '2026-12 Cumulative Update for Windows 11 (KB5050001)', kb: 'KB5050001', categories: ['Security Updates', 'Windows 11'], severity: 'Critical', size: 650e6, reboot: true, releasedAt: Date.UTC(2026, 11, 9) },
  { key: 'upd-def-1', title: 'Security Intelligence Update for Microsoft Defender (KB2267602)', kb: 'KB2267602', categories: ['Definition Updates', 'Microsoft Defender Antivirus'], size: 90e6, reboot: false },
  { key: 'upd-drv-1', title: 'Intel - Display - 31.0.101.5186', categories: ['Drivers'], size: 400e6, reboot: true },
];
const APPS = [{ key: 'Google.Chrome', title: 'Google Chrome', version: '120.0.6099.130', available: '131.0.6778.205' }, { key: 'Zoom.Zoom', title: 'Zoom Workplace', version: '6.0.2', available: '6.3.0' }];
const cmd = process.argv[2];
if (cmd === 'scan') {
  const has = (k) => st.installed.includes(k);
  process.stdout.write(`${JSON.stringify({ os: { updates: OS.filter((u) => !has(u.key)), rebootPending: !!st.reboot, lastInstallAt: st.at || null }, apps: { supported: true, items: APPS.filter((a) => !has(a.key)) } })}\n`);
} else if (cmd === 'install') {
  let input = '';
  process.stdin.on('data', (d) => { input += d; });
  process.stdin.on('end', () => {
    const job = JSON.parse(input || '{}');
    const out = { installed: [], failed: [], rebootRequired: false };
    for (const k of [...(job.os || []), ...(job.apps || [])]) {
      if (k === 'Zoom.Zoom') { out.failed.push({ title: k, error: 'winget exit 1: installer hash does not match' }); continue; }
      const u = OS.find((x) => x.key === k) || APPS.find((x) => x.key === k);
      if (!u) { out.failed.push({ title: k, error: 'no longer offered' }); continue; }
      st.installed.push(k); out.installed.push(u.title);
      if (u.reboot) { out.rebootRequired = true; st.reboot = true; }
    }
    st.at = Date.now();
    fs.writeFileSync(file, JSON.stringify(st));
    process.stdout.write(`${JSON.stringify(out)}\n`);
  });
}
