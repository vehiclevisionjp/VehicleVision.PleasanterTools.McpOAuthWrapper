// MCP 通信の流量制限の実機確認（#250）。Pleasanter 1.5.10.0（Docker）と、Docker 上のラッパー（Linux）で確かめる。
// 使い方（作業ディレクトリーは git 管理外）:
//   bash up.sh <workdir> pg                    DB と Pleasanter を起動（その後 pg/Parameters/McpServer.json の Enabled を true にして再起動し、ports.env の APPPORT を更新）
//   dotnet publish src/VehicleVision.PleasanterTools.McpOAuthWrapper -c Release -o <workdir>/wrapper
//   node e2e.cjs <workdir> pg setup            利用者の作成と最小権限ロール
//   node e2e.cjs <workdir> pg run              分・日・同時実行・複数台・KVS 停止・負荷
//   bash down.sh                               後片付け（vv250- のコンテナとネットワークだけ）
// 出力にパスワード・API キー・トークンの値は含めない。
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const http = require('http');
const { execFileSync, spawnSync } = require('child_process');
const L = require('./lib.cjs');

const W = L.workdir;
const ENV = { ...process.env, MSYS_NO_PATHCONV: '1' };
const docker = (...a) => execFileSync('docker', a, { encoding: 'utf8', env: ENV, stdio: ['ignore', 'pipe', 'pipe'] });
const NET = 'vv250-net';
const CALLBACK = 'http://127.0.0.1:18298/callback';
const checks = [];
const check = (name, ok, detail = '') => { checks.push([name, ok]); console.log(ok ? 'OK  ' : 'NG  ', name, detail); };
const sleep = ms => new Promise(r => setTimeout(r, ms));
const q = s => String(s).replace(/'/g, "''");
const one = s => L.sql(s).split('\n')[0].trim();

const usersEnvFile = path.join(W, 'users.env');
if (!fs.existsSync(usersEnvFile)) {
  const r = () => 'Aa1!' + crypto.randomBytes(12).toString('hex');
  fs.writeFileSync(usersEnvFile, ['USER_PW', 'ROLE_READER_PW'].map(k => `${k}=${r()}`).join('\n') + '\n');
}
const S = L.readEnv(usersEnvFile);
const USERS = ['vvr_alice', 'vvr_bob', 'vvr_shared'];

async function setup() {
  const adm = new L.Session();
  await adm.login('Administrator', 'pleasanter');
  await adm.post('/users/changepasswordatlogin', { Users_LoginId: 'Administrator', Users_Password: 'pleasanter', Users_ChangedPassword: L.secrets.ADMIN_NEW_PASSWORD, Users_ChangedPasswordValidator: L.secrets.ADMIN_NEW_PASSWORD, ControlId: 'ChangePasswordAtLogin' });
  await adm.post('/users/createapikey', { ControlId: 'CreateApiKey' });
  const adminKey = one(`SELECT ${L.C('ApiKey')} FROM ${L.T('Users')} WHERE ${L.C('UserId')} = 1`);
  for (const loginId of USERS) {
    const r = await L.apiPost('/api/users/create', { ApiKey: adminKey, LoginId: loginId, Name: loginId, Password: S.USER_PW, MailAddress: `${loginId}@example.invalid`, TenantId: 1 });
    console.log('作成', loginId, r.json && r.json.StatusCode);
    const s = new L.Session();
    await s.login(loginId, S.USER_PW);
    await s.post('/users/createapikey', { ControlId: 'CreateApiKey' });
  }
  const cols = ['TenantId', 'UserId', 'LoginId', 'ApiKey', 'Disabled', 'Lockout', 'LoginExpirationLimit', 'LoginExpirationPeriod', 'LastLoginTime'].map(L.C).join(', ');
  L.sql(`DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='vv250_reader') THEN CREATE ROLE vv250_reader LOGIN PASSWORD '${S.ROLE_READER_PW}'; END IF; END $$`);
  L.sql('GRANT CONNECT ON DATABASE "Implem.Pleasanter" TO vv250_reader');
  L.sql('GRANT USAGE ON SCHEMA "Implem.Pleasanter" TO vv250_reader');
  L.sql(`GRANT SELECT (${cols}) ON ${L.T('Users')} TO vv250_reader`);
  L.sql(`GRANT SELECT (${['TenantId', 'ContractSettings'].map(L.C).join(', ')}) ON ${L.T('Tenants')} TO vv250_reader`);
  console.log('setup 完了');
}

// ---- ラッパー（Docker、Linux）----
let certB64;
function certificate() {
  if (certB64) { return certB64; }
  const dir = path.join(W, 'wrapper-cert');
  fs.mkdirSync(dir, { recursive: true });
  const run = (...a) => execFileSync('openssl', a, { stdio: 'ignore' });
  run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', path.join(dir, 'k.pem'), '-out', path.join(dir, 'c.pem'), '-days', '2', '-subj', '/CN=vv250 oauth');
  run('pkcs12', '-export', '-inkey', path.join(dir, 'k.pem'), '-in', path.join(dir, 'c.pem'), '-out', path.join(dir, 'c.pfx'), '-passout', 'pass:');
  certB64 = fs.readFileSync(path.join(dir, 'c.pfx')).toString('base64');
  return certB64;
}
const issuer = n => `http://127.0.0.1:${18250 + n}/`;
function startWrapper(n, rateLimit, { redis = false } = {}) {
  const dir = path.join(W, n === 0 ? 'wrapper' : 'wrapper' + n);
  if (n !== 0 && !fs.existsSync(dir)) { fs.cpSync(path.join(W, 'wrapper'), dir, { recursive: true }); }
  fs.rmSync(path.join(dir, 'App_Data', 'Wrapper'), { recursive: true, force: true });
  fs.mkdirSync(path.join(dir, 'App_Data', 'Parameters'), { recursive: true });
  const g = {
    Enabled: true, Issuer: issuer(0), PleasanterUrl: `http://vv250-${L.kind}-app:8080/`, TenantId: 1, AllowDevelopmentHttp: true, PleasanterSession: { AllowInternalHttp: true },
    SigningCertificateBase64: certificate(), EncryptionCertificateBase64: certificate(),
    Clients: [{ ClientId: 'vv250', DisplayName: 'vv250 test', RedirectUris: [CALLBACK] }],
    ...(redis ? { StateStore: 'Redis', KvsConnectionString: 'vv250-redis:6379', KvsKeyPrefix: 'vv250' } : {}),
    McpRateLimit: rateLimit
  };
  fs.writeFileSync(path.join(dir, 'App_Data', 'Parameters', 'General.json'), JSON.stringify(g));
  const rds = { Dbms: 'PostgreSQL', Provider: 'Local', SqlCommandTimeOut: 30,
    UserConnectionString: `Server=vv250-pg-db;Database=Implem.Pleasanter;UID=vv250_reader;PWD=${S.ROLE_READER_PW};Search Path='"Implem.Pleasanter"'` };
  fs.writeFileSync(path.join(dir, 'App_Data', 'Parameters', 'Rds.json'), JSON.stringify(rds));
  const name = 'vv250-wrapper' + n;
  try { docker('rm', '-f', name); } catch { /* なし */ }
  docker('run', '-d', '--name', name, '--network', NET, '-p', `127.0.0.1:${18250 + n}:8080`, '-v', `${dir}:/app`, '-w', '/app', ...(process.env.E2E_WRAPPER_USER ? ['--user', process.env.E2E_WRAPPER_USER, '-e', 'HOME=/tmp'] : []),
    '-e', 'ASPNETCORE_ENVIRONMENT=Development', '-e', 'ASPNETCORE_URLS=http://0.0.0.0:8080', '-e', 'DOTNET_CLI_TELEMETRY_OPTOUT=1',
    '-e', 'Logging__LogLevel__Default=Information', 'mcr.microsoft.com/dotnet/sdk:10.0', 'dotnet', 'VehicleVision.PleasanterTools.McpOAuthWrapper.dll');
}
async function waitWrapper(n) {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(issuer(n) + 'health/live'); if (r.ok) { return; } } catch { /* 待つ */ }
    await sleep(1000);
  }
  throw new Error('wrapper did not start: ' + logs(n).slice(-2000));
}
const logs = n => { const r = spawnSync('docker', ['logs', 'vv250-wrapper' + n], { encoding: 'utf8', env: ENV }); return (r.stdout || '') + (r.stderr || ''); };
const wrapper = async (rl, opts) => { startWrapper(0, rl, opts); await waitWrapper(0); };

// ---- OAuth クライアント（API キーモード）----
class Browser {
  constructor() { this.jar = new Map(); }
  header() { return [...this.jar].map(([k, v]) => `${k}=${v}`).join('; '); }
  store(res) {
    for (const c of res.headers.getSetCookie()) {
      const [pair] = c.split(';'); const i = pair.indexOf('=');
      const name = pair.slice(0, i), value = pair.slice(i + 1);
      if (/expires=Thu, 01 Jan 1970/i.test(c) || value === '') { this.jar.delete(name); } else { this.jar.set(name, value); }
    }
  }
  async req(url, init = {}) {
    const res = await fetch(url.startsWith('http') ? url : issuer(0).replace(/\/$/, '') + url, { redirect: 'manual', ...init, headers: { cookie: this.header(), ...(init.headers || {}) } });
    this.store(res);
    return res;
  }
  async post(url, form) { return this.req(url, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(form).toString() }); }
}
const decode = s => s.replace(/&#x([0-9A-F]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16))).replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(+d)).replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>');
const hidden = (html, name) => decode((html.match(new RegExp(`name="${name}"[^>]*value="([^"]*)"`)) || [])[1] || '');
const verifier = 'v'.repeat(43);
const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
const authorizeUrl = () => `${issuer(0)}connect/authorize?` + new URLSearchParams({ client_id: 'vv250', response_type: 'code', redirect_uri: CALLBACK, scope: 'mcp offline_access', state: 'st', code_challenge: challenge, code_challenge_method: 'S256', resource: issuer(0) + 'mcp' });

// 利用者の API キーで入る。ログインした本人は loginId の利用者。
async function token(loginId) {
  const b = new Browser();
  const html = await (await b.req(authorizeUrl())).text();
  const action = decode((html.match(/<form[^>]*action="([^"]*account\/login[^"]*)"/) || [])[1] || '');
  const apiKey = one(`SELECT ${L.C('ApiKey')} FROM ${L.T('Users')} WHERE ${L.C('LoginId')} = '${q(loginId)}'`);
  const login = await b.post(action, { __RequestVerificationToken: hidden(html, '__RequestVerificationToken'), requestTicket: hidden(html, 'requestTicket'), decision: 'login', apiKey });
  const consent = await login.text();
  if (!/name="ticket"/.test(consent)) { throw new Error('同意画面に進めません'); }
  const caction = decode((consent.match(/<form[^>]*action="([^"]*account\/consent[^"]*)"/) || [])[1] || '');
  const post = await b.post(caction, { __RequestVerificationToken: hidden(consent, '__RequestVerificationToken'), requestTicket: hidden(consent, 'requestTicket'), ticket: hidden(consent, 'ticket'), decision: 'approve' });
  const step = await b.req(post.headers.get('location'));
  const code = new URL(step.headers.get('location')).searchParams.get('code');
  const tr = await fetch(issuer(0) + 'connect/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'authorization_code', client_id: 'vv250', code, redirect_uri: CALLBACK, code_verifier: verifier, resource: issuer(0) + 'mcp' }).toString() });
  return JSON.parse(await tr.text()).access_token;
}
const rpc = (method, id = 1) => JSON.stringify({ jsonrpc: '2.0', id, method, params: method === 'initialize' ? { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'vv250', version: '1' } } : {} });
// n 号機へ送る。Host は常に Issuer のホストにする（複数台を前段の 1 つのホスト名の裏に置く構成の再現）。
const mcp = (access, n = 0, body = rpc('initialize'), extra = {}) => new Promise((resolve, reject) => {
  const req = http.request({ host: '127.0.0.1', port: 18250 + n, path: '/mcp', method: 'POST', agent: false,
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: 'Bearer ' + access, host: '127.0.0.1:18250', 'content-length': Buffer.byteLength(body), ...extra } }, res => {
    let text = ''; res.on('data', d => { text += d; }); res.on('end', () => resolve({ status: res.statusCode, text, retry: res.headers['retry-after'], session: res.headers['mcp-session-id'] }));
  });
  req.on('error', reject); req.end(body);
});
const statuses = rs => rs.map(r => r.status).join(',');
const median = a => [...a].sort((x, y) => x - y)[Math.floor(a.length / 2)];
const p = (a, f) => [...a].sort((x, y) => x - y)[Math.min(a.length - 1, Math.floor(a.length * f))];

const only = (process.env.ONLY || '').split(',').filter(Boolean);
const stage = name => only.length === 0 || only.includes(name);
async function run() {
  try { docker('network', 'inspect', NET); } catch { docker('network', 'create', NET); }
  let t;

  if (stage('perf')) {
  // 1. 無効（既定）。
  await wrapper({});
  t = await token('vvr_alice');
  for (let i = 0; i < 100; i++) { await mcp(t); }
  const base = [];
  for (let i = 0; i < 300; i++) { const s = performance.now(); const r = await mcp(t); base.push(performance.now() - s); if (r.status !== 200) { check('無効: 200', false, String(r.status)); break; } }
  const first = await mcp(t);
  console.log('Pleasanter の初期応答の形:', first.text.slice(0, 120).replace(/[0-9a-f]{32,}/g, '<hex>'));
  check('無効のときは 300 回とも通る', base.length === 300);

  // 2. 有効（高い上限）で p50 を比べる。
  await wrapper({ PerUserPerWindow: 100000, PerUserPerDay: 1000000, MaxConcurrentPerUser: 1000, GlobalPerWindow: 100000, MaxConcurrentGlobal: 1000 });
  t = await token('vvr_alice');
  for (let i = 0; i < 100; i++) { await mcp(t); }
  const on = [];
  for (let i = 0; i < 300; i++) { const s = performance.now(); await mcp(t); on.push(performance.now() - s); }
  console.log(`負荷(逐次 300 回): 無効 p50=${median(base).toFixed(1)}ms p95=${p(base, 0.95).toFixed(1)}ms / 有効(全種類) p50=${median(on).toFixed(1)}ms p95=${p(on, 0.95).toFixed(1)}ms`);

  }
  if (stage('basic')) {
  // 3. 分の窓（60 秒の窓、上限 5）。
  await wrapper({ PerUserPerWindow: 5 });
  t = await token('vvr_alice');
  const tb = await token('vvr_bob');
  // 窓の境界をまたがないよう、窓の頭の直後から始める。
  const wait = 60 - (Date.now() / 1000 % 60); if (wait < 12) { await sleep((wait + 1) * 1000); }
  const rs = []; for (let i = 0; i < 8; i++) { rs.push(await mcp(t)); }
  check('分: 5 回通り 6 回目から 429', statuses(rs) === '200,200,200,200,200,429,429,429', statuses(rs));
  const denied = rs[5];
  check('分: Retry-After が 1〜60', denied.retry && +denied.retry >= 1 && +denied.retry <= 60, 'Retry-After=' + denied.retry);
  const j = JSON.parse(denied.text);
  check('分: JSON-RPC のエラー本文（code -32000・id null・どの上限か）', j.error.code === -32000 && j.id === null && j.error.message.includes('user-window'), j.error.message);
  const other = await mcp(tb);
  check('分: 別の利用者（bob）は影響を受けない', other.status === 200, String(other.status));
  await sleep((+denied.retry + 1) * 1000);
  check('分: 窓が替われば通る', (await mcp(t)).status === 200);
  const lg = logs(0);
  const rl = lg.split('\n').filter(l => l.includes('流量制限'));
  check('分: 超過のログは種類と数値の UserId だけで、同じ種類・利用者は 1 分に 1 回', rl.length === 1 && /種類 user-window、UserId \d+/.test(rl[0]), rl[0] && rl[0].replace(/^.*?(MCP 通信)/, '$1'));
  const apiKeyAlice = one(`SELECT ${L.C('ApiKey')} FROM ${L.T('Users')} WHERE ${L.C('LoginId')} = 'vvr_alice'`);
  check('分: ログにキー・トークンが出ない', !lg.includes(apiKeyAlice) && !lg.includes(t));

  // 4. 日の上限（Asia/Tokyo）。
  await wrapper({ PerUserPerDay: 3, DayTimeZoneId: 'Asia/Tokyo' });
  t = await token('vvr_alice');
  const rd = []; for (let i = 0; i < 5; i++) { rd.push(await mcp(t)); }
  check('日: 3 回通り 4 回目から 429', statuses(rd) === '200,200,200,429,429', statuses(rd));
  const jstNow = new Date(Date.now() + 9 * 3600e3);
  const expect = 86400 - (jstNow.getUTCHours() * 3600 + jstNow.getUTCMinutes() * 60 + jstNow.getUTCSeconds());
  check('日: Retry-After が日本時間の次の 0 時まで', Math.abs(+rd[3].retry - expect) <= 3, `Retry-After=${rd[3].retry} 期待≈${expect}`);
  check('日: メッセージが user-day', JSON.parse(rd[3].text).error.message.includes('user-day'));
  // 実機の KVS なしでは、再起動でメモリのカウンターが消える（文書化の確認）。
  await wrapper({ PerUserPerDay: 3, DayTimeZoneId: 'Asia/Tokyo' });
  t = await token('vvr_alice');
  check('日: メモリ保存は再起動で数え直す（仕様）', (await mcp(t)).status === 200);

  // 5. 共通用に作ったアカウント（vvr_shared）のキーで入る接続は、そのアカウント 1 つの枠になる。
  await wrapper({ PerUserPerWindow: 2 });
  const sa = await token('vvr_shared');
  const sb = await token('vvr_shared');
  const sc = await token('vvr_bob');
  const wait2 = 60 - (Date.now() / 1000 % 60); if (wait2 < 8) { await sleep((wait2 + 1) * 1000); }
  const ra = []; for (let i = 0; i < 2; i++) { ra.push(await mcp(sa)); }
  const rb = []; for (let i = 0; i < 2; i++) { rb.push(await mcp(sb)); }
  const rc = []; for (let i = 0; i < 2; i++) { rc.push(await mcp(sc)); }
  check('共通用のアカウント: 同じキーの 2 接続は 1 つの枠（合わせて 2 回通り、続きは 429）。bob は別枠', statuses(ra) === '200,200' && statuses(rb) === '429,429' && statuses(rc) === '200,200', statuses(ra) + ' / ' + statuses(rb) + ' / ' + statuses(rc));

  // 6. 同時実行。
  await wrapper({ MaxConcurrentPerUser: 2 });
  t = await token('vvr_alice');
  const burst = await Promise.all(Array.from({ length: 40 }, () => mcp(t)));
  const ok = burst.filter(r => r.status === 200).length, ng = burst.filter(r => r.status === 429).length;
  check('同時実行: 40 並列で 429 が出て、200 も通る（上限 2）', ng > 0 && ok >= 2 && ok + ng === 40, `200=${ok} 429=${ng}`);
  if (ng > 0) { console.log('   同時実行の 429 の例:', burst.find(r => r.status === 429).text); }
  const after = await mcp(t);
  check('同時実行: 終わったあとは枠が戻って通る', after.status === 200, String(after.status));
  // SSE（GET /mcp）が Pleasanter で使えるか、使えるなら枠を占有するか。
  const sess = (await mcp(t)).session;
  const sse = await fetch(issuer(0) + 'mcp', { method: 'GET', headers: { accept: 'text/event-stream', authorization: 'Bearer ' + t, ...(sess ? { 'mcp-session-id': sess } : {}) } }).catch(e => ({ status: 'ERR ' + e.message }));
  console.log('   GET /mcp（SSE）の応答: status=' + sse.status + ' content-type=' + (sse.headers && sse.headers.get('content-type')));
  if (sse.body) { try { await sse.body.cancel(); } catch { /* 閉じる */ } }

  }
  if (stage('sse')) {
    // 長い通信（GET /mcp の SSE）が同時実行の枠を占有するか、切断で戻るか。
    await wrapper({ MaxConcurrentPerUser: 1 });
    t = await token('vvr_alice');
    const sess = (await mcp(t)).session;
    const open = () => new Promise(resolve => {
      const req = http.request({ host: '127.0.0.1', port: 18250, path: '/mcp', method: 'GET', agent: false,
        headers: { accept: 'text/event-stream', authorization: 'Bearer ' + t, host: '127.0.0.1:18250', ...(sess ? { 'mcp-session-id': sess } : {}) } }, res => {
        resolve({ status: res.statusCode, type: res.headers['content-type'], req, res });
      });
      req.on('error', e => resolve({ status: 'ERR ' + e.message, req }));
      setTimeout(() => resolve({ status: 'pending（4 秒たっても応答の先頭が来ない）', req }), 4000);
      req.end();
    });
    const g = await open();
    console.log('   GET /mcp（ラッパー経由）: status=' + g.status + ' content-type=' + g.type);
    await sleep(1500);
    const during = await mcp(t);
    const stillOpen = g.res ? (!g.res.destroyed && !g.res.complete) : String(g.status).startsWith('pending');
    console.log('   GET の最中の POST: status=' + during.status + '、GET は開いたまま=' + stillOpen);
    if (stillOpen) {
      check('SSE: 開いている GET が同時実行の枠を占有し、同じ利用者の POST は 429', during.status === 429, String(during.status));
      g.req.destroy();
      await sleep(1500);
      const afterClose = await mcp(t);
      check('SSE: GET を閉じると枠が戻る', afterClose.status === 200, String(afterClose.status));
    } else {
      console.log('   本体の GET /mcp は長い接続にならず（status=' + g.status + '）、SSE の占有は Pleasanter 1.5.10.0 では再現できない（未検証扱い）');
      check('SSE: 本体が長い接続を開かないときも枠は戻る', during.status === 200, String(during.status));
    }
  }
  if (stage('multi')) {
  // 7. 複数台と KVS。
  try { docker('rm', '-f', 'vv250-redis'); } catch { /* なし */ }
  docker('run', '-d', '--name', 'vv250-redis', '--network', NET, 'redis:7-alpine');
  await sleep(2000);
  startWrapper(0, { PerUserPerDay: 4, GlobalPerWindow: 1000 }, { redis: true });
  startWrapper(1, { PerUserPerDay: 4, GlobalPerWindow: 1000 }, { redis: true });
  await waitWrapper(0); await waitWrapper(1);
  t = await token('vvr_alice');
  const multi = []; for (let i = 0; i < 7; i++) { multi.push(await mcp(t, i % 2)); }
  check('複数台: 2 台に交互に送っても 1 日の上限 4 を共有する', statuses(multi) === '200,200,200,200,429,429,429', statuses(multi));
  const keys = docker('exec', 'vv250-redis', 'redis-cli', '--scan', '--pattern', '*rl:*').trim().split('\n').filter(Boolean);
  console.log('   KVS のキー:', keys.join(' | '));
  check('複数台: KVS のカウンターのキーは数値の ID と日付だけ', keys.length >= 1 && keys.every(k => /^\{vv250\}:rl:1:[wd]:[ug]:(\d+:)?\d+$|^\{vv250\}:rl:1:w:g:\d+$/.test(k)));
  const ttl = docker('exec', 'vv250-redis', 'redis-cli', 'ttl', keys.find(k => k.includes(':d:u:'))).trim();
  check('複数台: 日のカウンターは期限つき（自動で消える）', +ttl > 0, 'ttl=' + ttl + 's');
  // KVS 停止。
  const bobT = await token('vvr_bob');
  docker('stop', 'vv250-redis');
  const t0 = performance.now();
  const stopped = await mcp(bobT, 0);
  const dt = performance.now() - t0;
  console.log(`   KVS 停止中の MCP 通信: status=${stopped.status} 所要=${dt.toFixed(0)}ms`);
  const stopped2 = await mcp(bobT, 1);
  console.log(`   2 台目: status=${stopped2.status}`);
  const lg0 = logs(0);
  console.log('   ラッパーのログ（保存先の警告）:', (lg0.split('\n').filter(l => l.includes('流量制限の計数')).slice(-1)[0] || '(なし)').replace(/^.*?(流量制限)/, '$1'));
  docker('start', 'vv250-redis');
  await sleep(3000);
  // 計数だけが失敗する場合（KVS の接続・認証・トークンの読み取りは生きていて、Lua スクリプトだけが拒否される）。フェイルオープンの確認。
  const warm = await mcp(bobT, 0);
  console.log('   KVS 復旧後: status=' + warm.status);
  docker('exec', 'vv250-redis', 'redis-cli', 'ACL', 'SETUSER', 'default', '-@scripting');
  const fo = []; const f0 = performance.now(); for (let i = 0; i < 6; i++) { fo.push(await mcp(bobT, 0)); }
  console.log(`   計数だけ失敗（スクリプト禁止）: ${statuses(fo)} 6 回で ${(performance.now() - f0).toFixed(0)}ms`);
  check('フェイルオープン: 計数の保存先が失敗しても通る（日の上限 4 を超えても 429 にならない）', fo.every(r => r.status === 200), statuses(fo));
  const wl = logs(0).split(String.fromCharCode(10)).filter(l => l.includes('流量制限の計数の保存先'));
  check('フェイルオープン: 警告を記録し、例外は種類名だけ（接続情報・値を含まない）', wl.length >= 1 && /例外 \w+/.test(wl[0]) && !/vv250-redis/.test(wl[0]), (wl[0] || '').replace(/^.*?(流量制限)/, '$1'));
  docker('exec', 'vv250-redis', 'redis-cli', 'ACL', 'SETUSER', 'default', '+@scripting');

  }

  const ng2 = checks.filter(c => !c[1]);
  console.log(`\n${checks.length - ng2.length}/${checks.length} 件が OK`);
  process.exit(ng2.length ? 1 : 0);
}

const cmd = process.argv[4] || 'run';
({ setup, run })[cmd]().catch(e => { console.error(e); process.exit(2); });
