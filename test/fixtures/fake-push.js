'use strict';
// Stands in for the remote Windows install in tests: checks what the scanner
// passed and saves the one-time auth key so the test can "be" the new PC.
const fs = require('node:fs');
if (process.env.MG_PW !== 'Sup3r-secret!' || process.env.MG_USER !== 'admin') { console.log('Access is denied.'); process.exit(1); }
fs.writeFileSync(process.env.MG_FAKE_PUSH_OUT, process.env.MG_KEY);
console.log(`installer started on ${process.argv[2]} (WMI)`);
