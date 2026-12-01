// #213 実機試験の共通部品。秘密は workdir（ignored の temp）の secrets.env から読み、出力しない。
// Pleasanter への HTTP は、Cookie の入れ物だけを持つ最小のクライアントで行う（ブラウザー不要）。
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const workdir = path.resolve(process.env.WORKDIR || process.argv[2] || '.');
const kind = process.env.KIND || process.argv[3] || 'pg';
const readEnv = f => Object.fromEntries(fs.readFileSync(f, 'utf8').split(/\r?\n/).filter(Boolean).map(l => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
const secrets = readEnv(path.join(workdir, 'secrets.env'));
const ports = readEnv(path.join(workdir, kind, 'ports.env'));
const BASE = `http://127.0.0.1:${ports.APPPORT}`;
const PFX = process.env.VV_PREFIX || "vv213";
const DB = `${PFX}-${kind}-db`;

// 管理用の SQL（DB コンテナの中で、管理者の資格情報で実行する。試験用 DB だけが対象）。
function sql(q) {
  const env = { ...process.env, MSYS_NO_PATHCONV: '1' };
  if (kind === 'mssql') {
    return execFileSync('docker', ['exec', DB, '/opt/mssql-tools18/bin/sqlcmd', '-C', '-S', 'localhost', '-U', 'sa', '-P', secrets.DB_ADMIN_PASSWORD,
      '-d', 'Implem.Pleasanter', '-h', '-1', '-W', '-s', '|', '-Q', 'SET NOCOUNT ON; ' + q], { encoding: 'utf8', env }).trim();
  }
  if (kind === 'mysql') {
    return execFileSync('docker', ['exec', DB, 'mysql', '-uroot', '-p' + secrets.DB_ADMIN_PASSWORD, 'Implem.Pleasanter', '-N', '-B', '-e', q], { encoding: 'utf8', env }).trim().replace(/\t/g, '|');
  }
  return execFileSync('docker', ['exec', DB, 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'Implem.Pleasanter', '-At', '-c', q], { encoding: 'utf8', env }).trim();
}
// 識別子の引用（PostgreSQL はスキーマ付き）
const T = name => kind === 'mssql' ? name : kind === 'mysql' ? '`' + name + '`' : `"Implem.Pleasanter"."${name}"`;
const C = name => kind === 'mssql' ? name : kind === 'mysql' ? '`' + name + '`' : `"${name}"`;
const BOOL = v => (kind === 'pg' ? (v ? 'true' : 'false') : (v ? '1' : '0'));

class Session {
  constructor() { this.jar = new Map(); }
  cookieHeader() { return [...this.jar].map(([k, v]) => `${k}=${v}`).join('; '); }
  store(res) {
    for (const c of res.headers.getSetCookie()) {
      const [pair] = c.split(';');
      const i = pair.indexOf('=');
      const name = pair.slice(0, i), value = pair.slice(i + 1);
      if (/expires=Thu, 01 Jan 1970/i.test(c) || value === '') { this.jar.delete(name); } else { this.jar.set(name, value); }
    }
  }
  async post(p, form) {
    const res = await fetch(BASE + p, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: this.cookieHeader() }, body: new URLSearchParams(form).toString() });
    this.store(res);
    return { status: res.status, text: await res.text() };
  }
  async login(loginId, password) {
    const r = await this.post('/users/authenticate', { Users_LoginId: loginId, Users_Password: password, ControlId: 'Authenticate' });
    return r;
  }
  hasAuthCookie() { return [...this.jar.keys()].some(k => k.startsWith('.AspNetCore.Cookies')); }
}

const apiPost = async (p, body) => {
  const res = await fetch(BASE + p, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ApiVersion: 1.1, ...body }) });
  return { status: res.status, json: await res.json().catch(() => null) };
};
const hex128 = /[0-9a-f]{128}/g;
// 応答の本文からキーを伏せる（記録に残さない）
const redact = s => s.replace(hex128, '<hex128>');

module.exports = { PFX, workdir, kind, secrets, ports, BASE, DB, sql, T, C, BOOL, Session, apiPost, redact, readEnv };
