#!/usr/bin/env node
'use strict';
// Downloads the Apache Guacamole browser client (guacamole-common-js 1.5.5,
// Apache License 2.0) that the remote-desktop window needs, checks every file
// against the SHA-256 below, and writes server/public/vendor/guacamole-common.js.
//
//   node scripts/fetch-guacamole-client.js              # download (or refresh)
//   node scripts/fetch-guacamole-client.js --if-missing # skip if already there
//
// Meshgate itself has no dependencies; this is the only third-party code, and
// only the browser loads it.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const TAG = '1.5.5';
const BASE = `https://raw.githubusercontent.com/apache/guacamole-client/${TAG}`;
const MODULES = 'guacamole-common-js/src/main/webapp/modules';
const OUT_DIR = path.join(__dirname, '..', 'server', 'public', 'vendor');
const OUT = path.join(OUT_DIR, 'guacamole-common.js');

const SHA256 = {
  'ArrayBufferReader.js': '3bd599280913886fe49a6c8d9a5cae1558c9bd2eb394f2d3fc637884fee0d745',
  'ArrayBufferWriter.js': '379578c2a037d964f2876760871a41e4037c9169e1cfa2fc30faa433a0bdc0b3',
  'AudioContextFactory.js': '255faf492f45e55028840c4bd812fad8bd064916365d6482c01726f0632e8145',
  'AudioPlayer.js': '05e862d3487ea03593374176d23b24baef0d374b9d165b0620da9dc3ea9017e7',
  'AudioRecorder.js': '8ecd121acbe88cee46e9094036ff662ae1da37c57d3af7c73b59a662e532cf21',
  'BlobReader.js': '0fc23dc73b3c7a425c5cf7c5d1881ebfa7a95430e0f593fbbd8754f09c367c3d',
  'BlobWriter.js': '612d853123afc69022df3e5f39cc36b6d94f55dacffdf6512208c157ba49bdc6',
  'Client.js': 'ff86a9011297db589d876c54d7f6882af8c99c90f70345fecfea18b32ddf4262',
  'DataURIReader.js': 'edd8b7d2f3414bd59cf25607ac4ee63e1093fa207d2e3844d9afbb3626ca01f5',
  'Display.js': '28dfa79f1a26c16cf33f31be037a415c2615b4a613aaff1ad14b79fd94d9121d',
  'Event.js': 'bf09e46fd07c7a4864ee501a21d018817aaa93e9eb42115af6bf81f90ff67305',
  'InputSink.js': 'ce49229c0e5bf526e0b0fbdc5fbfbb9ea2ead49c64851f8fa29d9fe2207c372f',
  'InputStream.js': 'd43f4a63e2060dbd2419a0177cbd099648a2c3e808f5750c5aa9e6a064235b66',
  'IntegerPool.js': 'f7c249a673063bb64792d312b984caf232cf7811d4306693e0cba38e8a57d0df',
  'JSONReader.js': 'b50a5bf6db3f2c9585c0481c625fd559b84626864620cc9148f9ef659284888b',
  'Keyboard.js': '5d4a69bb1c5fd85e724de1c734efd40478c9ca410d69b37cba289a04edf8efd8',
  'Layer.js': 'fffe3e9fd01bda5bb5afca8aade963f7d51969ad3bf9c90126160d3cd7ba061b',
  'Mouse.js': 'e2a44533028bcdb33dc8652d0b95e6e414d0faa47fb66a8bd9e9352f96dc3dea',
  'Namespace.js': '56f80c003d66b351a3c6d8be95c020a90b5209a90bf89b6be857850365f14b9b',
  'Object.js': '320da28d8cb5888407d7b793e4232523e022891a19be489104bea4fdb9f22223',
  'OnScreenKeyboard.js': '2436f5e14a0f517cd170a809f3b0741081043809d8c5c43a68444d249bc395ff',
  'OutputStream.js': '5f62a846cf11c7e3fbaae5b6573b2d18a14ae12d12d561111f030fc3d3423387',
  'Parser.js': '1dba29d19f35899b924162eddd0b746afccb459166e6b67acdaff72eed2a2478',
  'Position.js': '1f14bf64fdd6682abad69beeb40de8032cab02a7a41ce5ffccab9f9e0a5d598f',
  'RawAudioFormat.js': '1c4d34d3296cc11fa0bcc49dc7de2bf33e1af71c743bf9e2d9633a7545447c50',
  'SessionRecording.js': 'baa1d6fd5a72dc1f4e4996dbd1edcb414a427044189c15385952a80cc6562735',
  'Status.js': '48a27c431a85a8b505144bec69c5bf7165ce48475f9dce9045e2f056f9d41002',
  'StringReader.js': '3492cadffcc69e098522b1b12b5a43e79335c7086e47ff952f164c013f19733a',
  'StringWriter.js': 'c65bd837e33be92c2660be0ef5eb9a0afc9a6b428b672fcd51dd61647bc3d202',
  'Touch.js': '2590f818227423ddbedc0628a4b6f86e62716b8cf027abc04a37a338a002b091',
  'Tunnel.js': '34f87a93920d480d523da3205655a45a5e37d982dc4af433be9ed0080b8b2423',
  'UTF8Parser.js': '91dd7f7b29945815e473fa1abde19047d5a841ae638f2879d2e54143b40386ea',
  'Version.js': 'ed8331d49f75c33469a731c551fa0e958a8bd9aa1464a6aa7727632a04f8258b',
  'VideoPlayer.js': '38d2dee4158dac775e72d4f39ea5edbcb742329b4bf19966381bdbb59b7c9374',
  'LICENSE': '3c7f148c26065e0a581b5dda114e68e16243bf5ae0b4f6209749a0e3373201d5',
  'NOTICE': '9f1ec0252c59b209f5470b739039fcb5d29f51d832cef643000bf5e1d3dd29ff',
};

async function get(rel) {
  const res = await fetch(`${BASE}/${rel}`);
  if (!res.ok) throw new Error(`${rel}: HTTP ${res.status}`);
  const buf = Buffer.from(await res.arrayBuffer());
  const name = path.basename(rel);
  const sum = crypto.createHash('sha256').update(buf).digest('hex');
  if (sum !== SHA256[name]) throw new Error(`${name}: checksum mismatch (got ${sum}); refusing to install`);
  return buf.toString('utf8');
}

async function main() {
  if (process.argv.includes('--if-missing') && fs.existsSync(OUT)) return console.log(`already installed: ${path.relative(process.cwd(), OUT)}`);
  const files = Object.keys(SHA256).filter((f) => f.endsWith('.js')).sort((a, b) => (a === 'Namespace.js' ? -1 : b === 'Namespace.js' ? 1 : a.localeCompare(b)));
  console.log(`downloading guacamole-common-js ${TAG} (${files.length} files)…`);
  const parts = [];
  for (const f of files) parts.push(`/* ---- ${f} ---- */\n${await get(`${MODULES}/${f}`)}`);
  const license = await get('LICENSE');
  const notice = await get('NOTICE');
  fs.mkdirSync(OUT_DIR, { recursive: true });
  fs.writeFileSync(OUT, `/*! guacamole-common-js ${TAG} — Apache License 2.0 — https://guacamole.apache.org/\n *  Unmodified modules from apache/guacamole-client ${TAG}, concatenated by scripts/fetch-guacamole-client.js.\n *  See LICENSE-guacamole.txt and NOTICE-guacamole.txt in this folder. */\n${parts.join('\n')}\n`);
  fs.writeFileSync(path.join(OUT_DIR, 'LICENSE-guacamole.txt'), license);
  fs.writeFileSync(path.join(OUT_DIR, 'NOTICE-guacamole.txt'), notice);
  console.log(`installed ${path.relative(process.cwd(), OUT)} (${Math.round(fs.statSync(OUT).size / 1024)} KB)`);
}

main().catch((e) => { console.error(`error: ${e.message}`); process.exit(1); });
