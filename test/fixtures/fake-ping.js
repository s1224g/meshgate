'use strict';
// Stands in for ping(8) in tests: the addresses listed (one per line) in the
// file named by MG_FAKE_ALIVE_FILE answer, with the TTL after a space.
const fs = require('node:fs');
const ip = process.argv[2];
const line = fs.readFileSync(process.env.MG_FAKE_ALIVE_FILE, 'utf8').split('\n').find((l) => l.split(' ')[0] === ip);
if (!line) { console.log(`From ${ip} icmp_seq=1 Destination Host Unreachable`); process.exit(1); }
console.log(`64 bytes from ${ip}: icmp_seq=1 ttl=${line.split(' ')[1] || 64} time=0.42 ms`);
