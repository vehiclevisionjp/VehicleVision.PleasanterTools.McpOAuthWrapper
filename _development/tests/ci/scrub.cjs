#!/usr/bin/env node
// 通し確認の出力・コンテナのログから、秘密が出ないように伏せる。標準入力を標準出力へ流す。
// 使い方: node scrub.cjs <workdir> [--logs]
//   - workdir 直下の *.env（secrets.env・users.env・ldap.env など。乱数で作った秘密）の値を、そのまま伏せる。
//   - JWT・長い 16 進数・長い Base64URL の文字列を伏せる。
//   - --logs（コンテナのログ）のときは、秘密を連想させる語（password・secret・apikey・cookie・authorization など）を含む行を捨てる。
const fs = require('fs');
const path = require('path');
const readline = require('readline');

const workdir = path.resolve(process.argv[2] || '.');
const dropLines = process.argv.includes('--logs');
const keywords = /password|passwd|secret|api[-_ ]?key|authorization|cookie|bearer|id_token|access_token|refresh_token|samlresponse|connectionstring|PWD=/i;
let values = [];
let loadedAt = 0;
function load() {
  const now = Date.now();
  if (now - loadedAt < 1000) { return; }
  loadedAt = now;
  const found = new Set();
  try {
    for (const name of fs.readdirSync(workdir)) {
      if (!name.endsWith('.env')) { continue; }
      for (const line of fs.readFileSync(path.join(workdir, name), 'utf8').split(/\r?\n/)) {
        const i = line.indexOf('=');
        const value = i < 0 ? '' : line.slice(i + 1).trim();
        if (value.length >= 8) { found.add(value); }
      }
    }
  } catch { /* 作業ディレクトリーが無い間は何もしない */ }
  values = [...found].sort((a, b) => b.length - a.length);
}
function scrub(text) {
  load();
  for (const value of values) { text = text.split(value).join('***'); }
  return text
    .replace(/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g, '[jwt]')
    .replace(/\b[0-9a-fA-F]{32,}\b/g, '[hex]')
    .replace(/[A-Za-z0-9_-]{48,}/g, '[long]');
}
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', line => {
  if (dropLines && keywords.test(line)) { return; }
  process.stdout.write(scrub(line) + '\n');
});
