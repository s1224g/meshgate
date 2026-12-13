#!/usr/bin/env node
'use strict';
process.removeAllListeners('warning'); // silence node:sqlite "experimental" notice
const rt = require('./lib/runtime');
rt.ensureSqlite();
const { createApp } = require('./app');

const port = rt.portArg(8080);
const host = process.env.HOST || '0.0.0.0';
const { server, cfg } = createApp();
rt.listenOrExplain(server, port, host, () => {
  console.log(`Meshgate control plane is running — open http://localhost:${port} in your browser`);
  console.log(`  database: ${cfg.dbPath}`);
  if (!cfg.publicUrl) console.log('  tip: set MESHGATE_PUBLIC_URL=https://vpn.example.com so device login links use your public address');
});
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => server.close(() => process.exit(0)));
