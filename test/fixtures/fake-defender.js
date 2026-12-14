'use strict';
// A stand-in for the agent's Defender PowerShell check: prints the same JSON
// shape. FAKE_DEFENDER (a JSON string) overrides the default healthy answer.
const now = Date.now();
const out = process.env.FAKE_DEFENDER ? JSON.parse(process.env.FAKE_DEFENDER) : {
  products: ['Windows Defender'],
  status: { mode: 'Normal', service: true, antivirus: true, realtime: true, tamper: true, sigVersion: '1.421.0.0', sigUpdated: now - 3600_000, engine: '1.1.24090.11', quickScan: now - 86400_000, fullScan: null },
  threats: [{ id: '{6F1B2C3D-0000-4000-8000-000000000001}', name: 'Virus:DOS/EICAR_Test_File', severity: 5, status: 3, resources: ['file:_C:\\Users\\scott\\Downloads\\eicar.com'], at: now - 600_000 }],
};
process.stdout.write(`\uFEFF${JSON.stringify(out)}\r\n`);
