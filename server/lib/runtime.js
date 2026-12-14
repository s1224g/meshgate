'use strict';
// Startup checks so problems show a clear message instead of a stack trace.
const { spawnSync } = require('node:child_process');

function ensureSqlite() {
  try {
    require('node:sqlite');
    return;
  } catch { /* fall through */ }
  const [major, minor] = process.versions.node.split('.').map(Number);
  const supported = major > 22 || (major === 22 && minor >= 5);
  if (supported && !process.execArgv.includes('--experimental-sqlite')) {
    // Node 22.5–22.12 ships SQLite behind a flag: restart ourselves with it.
    const r = spawnSync(process.execPath, ['--experimental-sqlite', ...process.execArgv, ...process.argv.slice(1)], { stdio: 'inherit' });
    process.exit(r.status ?? 1);
  }
  console.error(`\nSBS Command Center needs Node.js 22.5 or newer (you have ${process.version}).`);
  console.error('Install the current LTS from https://nodejs.org, open a NEW terminal, and run "node --version" to confirm.\n');
  process.exit(1);
}

function listenOrExplain(server, port, host, onReady) {
  server.on('error', (e) => {
    if (e.code === 'EADDRINUSE') console.error(`\nPort ${port} is already in use. Stop the other program or pick another port, e.g.\n  node scripts/demo.js --port 8081\n`);
    else if (e.code === 'EACCES') console.error(`\nNot allowed to use port ${port}. Try a port above 1024, e.g. --port 8081\n`);
    else console.error(e);
    process.exit(1);
  });
  server.listen(port, host, onReady);
}

// --port 8081 works on every OS (setting PORT=... differs between shells).
function portArg(fallback) {
  const i = process.argv.indexOf('--port');
  return +(i > -1 ? process.argv[i + 1] : process.env.PORT) || fallback;
}

module.exports = { ensureSqlite, listenOrExplain, portArg };
