// 許可・拒否リストの実機確認（#213）。Pleasanter 1.5.10.0 の実際のスキーマ（Docker）の Users・Depts・Groups・GroupMembers・GroupChildren を、
// Docker 上のラッパー（Linux）が読み取り専用の最小権限ロールで判定する。API キーモード（A）と ID／パスワードモード（B）の両方で確かめる。
// 使い方（作業ディレクトリーは git 管理外）:
//   node e2e.cjs <workdir> <pg|mssql|mysql> setup    管理者の初期化、利用者・組織・グループの作成、最小権限ロール
//   node e2e.cjs <workdir> <pg|mssql|mysql> run      判定・反映時間・秘密の確認
//   node e2e.cjs <workdir> <pg|mssql|mysql> perf     通信ごとの判定の負荷（保持なし／あり）
// 前提: up.sh、dotnet publish -c Release -o <workdir>/wrapper を済ませる。出力にパスワード・API キーの値は含めない。
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync, spawnSync } = require('child_process');
const L = require('./lib.cjs');

const W = L.workdir;
const ENV = { ...process.env, MSYS_NO_PATHCONV: '1' };
const docker = (...a) => execFileSync('docker', a, { encoding: 'utf8', env: ENV, stdio: ['ignore', 'pipe', 'pipe'] });
const PFX = L.PFX;
const PORT = Number(process.env.VV_PORT || 18213);
const ISSUER = `http://127.0.0.1:${PORT}/`;
// 要求の送り先（複数台の試験で、ラッパーの別のインスタンスへ切り替える。Issuer は変えない）
const target = { base: ISSUER, headers: {} };
const CALLBACK = 'http://127.0.0.1:18298/callback';
const NET = `${PFX}-net`;
const checks = [];
const check = (name, ok, detail = '') => { checks.push([name, ok]); console.log(ok ? 'OK  ' : 'NG  ', name, detail); };

const usersEnvFile = path.join(W, 'users.env');
function userSecrets() {
  if (!fs.existsSync(usersEnvFile)) {
    const r = () => 'Aa1!' + crypto.randomBytes(12).toString('hex');
    fs.writeFileSync(usersEnvFile, ['USER_PW', 'ROLE_READER_PW', 'ROLE_NOGROUP_PW', 'ROLE_PW_PW'].map(k => `${k}=${r()}`).join('\n') + '\n');
  }
  return L.readEnv(usersEnvFile);
}
const S = userSecrets();
const q = s => String(s).replace(/'/g, "''");

// 利用者: alice(組織 A、グループ G12 の直接所属＝G10→G11→G12 の孫)、bob(組織 B。組織 B が G11 の所属)、carol(組織 C)、
//        dave(組織 A、循環する GA・GB の GB の所属)、erin(組織なし)、shared(共通アカウント)
const USERS = ['vva_alice', 'vva_bob', 'vva_carol', 'vva_dave', 'vva_erin', 'vva_shared'];
const DEPTS = { A: 'vva_deptA', B: 'vva_deptB', C: 'vva_deptC' };
const GROUPS = ['vva_G10', 'vva_G11', 'vva_G12', 'vva_GA', 'vva_GB', 'vva_G99'];
const ids = {}; // 名前 -> 数値の ID（出力しない）

const one = s => L.sql(s).split('\n')[0].trim();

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
  const t = n => L.T(n), c = n => L.C(n);
  // 組織とグループ（本体の画面・API ではなく SQL で作る。ID は自動採番に任せ、名前で引き直す）
  for (const name of Object.values(DEPTS)) {
    L.sql(`INSERT INTO ${t('Depts')} (${['TenantId', 'DeptCode', 'DeptName', 'Creator', 'Updator'].map(c).join(',')}) VALUES (1, '${name}', '${name}', 1, 1)`);
  }
  for (const name of GROUPS) {
    L.sql(`INSERT INTO ${t('Groups')} (${['TenantId', 'GroupName', 'Creator', 'Updator'].map(c).join(',')}) VALUES (1, '${name}', 1, 1)`);
  }
  const deptId = n => one(`SELECT ${c('DeptId')} FROM ${t('Depts')} WHERE ${c('DeptName')} = '${n}'`);
  const groupId = n => one(`SELECT ${c('GroupId')} FROM ${t('Groups')} WHERE ${c('GroupName')} = '${n}'`);
  const userId = n => one(`SELECT ${c('UserId')} FROM ${t('Users')} WHERE ${c('LoginId')} = '${n}'`);
  const fs2 = { A: deptId(DEPTS.A), B: deptId(DEPTS.B), C: deptId(DEPTS.C) };
  for (const n of GROUPS) { ids[n] = groupId(n); }
  for (const n of USERS) { ids[n] = userId(n); }
  const setDept = (u, d) => L.sql(`UPDATE ${t('Users')} SET ${c('DeptId')} = ${d} WHERE ${c('LoginId')} = '${u}'`);
  setDept('vva_alice', fs2.A); setDept('vva_bob', fs2.B); setDept('vva_carol', fs2.C); setDept('vva_dave', fs2.A);
  const child = (parent, kid) => L.sql(`INSERT INTO ${t('GroupChildren')} (${['GroupId', 'ChildId', 'Creator', 'Updator'].map(c).join(',')}) VALUES (${ids[parent]}, ${ids[kid]}, 1, 1)`);
  child('vva_G10', 'vva_G11'); child('vva_G11', 'vva_G12');
  child('vva_GA', 'vva_GB'); child('vva_GB', 'vva_GA'); // 循環（本体の画面では作れない。DB 直接の操作や LDAP の同期で起こり得る）
  const member = (g, d, u, childGroup) => L.sql(`INSERT INTO ${t('GroupMembers')} (${['GroupId', 'DeptId', 'UserId', 'ChildGroup', 'Creator', 'Updator'].map(c).join(',')}) VALUES (${ids[g]}, ${d}, ${u}, ${L.BOOL(childGroup)}, 1, 1)`);
  member('vva_G12', 0, ids.vva_alice, false);
  member('vva_G11', fs2.B, 0, false); // 組織 B がグループ G11 の所属
  member('vva_GB', 0, ids.vva_dave, false);
  // 本体が子グループの所属者を展開して持つ行（ChildGroup = true）。ラッパーは使わない（古い可能性があるため）。
  // alice が G10・G11 に ChildGroup = true で載っている。G99 は、展開の写しにだけ載った人の確認用（拒否の対象にしても効かない）。
  member('vva_G10', 0, ids.vva_alice, true); member('vva_G11', 0, ids.vva_alice, true);
  member('vva_G99', 0, ids.vva_erin, true);
  L.sql(`UPDATE ${t('Users')} SET ${c('DeptId')} = 0 WHERE ${c('LoginId')} = 'vva_erin'`);
  fs.writeFileSync(path.join(W, kindDir(), 'ids.json'), JSON.stringify({ ids, depts: fs2 }));
  roles();
  console.log('setup 完了');
}
const kindDir = () => L.kind;
const loadIds = () => JSON.parse(fs.readFileSync(path.join(W, L.kind, 'ids.json'), 'utf8'));

const READER_USERS = ['TenantId', 'UserId', 'LoginId', 'ApiKey', 'Disabled', 'Lockout', 'LoginExpirationLimit', 'LoginExpirationPeriod', 'LastLoginTime'];
// 許可・拒否リストの最小権限（導入手順に載せる列）。組織・グループを使うときだけ足す。
const GROUP_COLS = { Users: ['DeptId'], Groups: ['TenantId', 'GroupId', 'Disabled'], GroupMembers: ['GroupId', 'DeptId', 'UserId', 'ChildGroup'], GroupChildren: ['GroupId', 'ChildId'] };
function roles() {
  roleSql('vv213_reader', S.ROLE_READER_PW, { Users: [...READER_USERS, ...GROUP_COLS.Users], Groups: GROUP_COLS.Groups, GroupMembers: GROUP_COLS.GroupMembers, GroupChildren: GROUP_COLS.GroupChildren });
  roleSql('vv213_nogroup', S.ROLE_NOGROUP_PW, { Users: READER_USERS });
  // ID／パスワードモードの Password などの読み取りは、別の資格情報（PasswordConnectionString）に分ける。
  roleSql('vv213_pw', S.ROLE_PW_PW, { Users: ['TenantId', 'UserId', 'LoginId', 'Password', 'PasswordExpirationTime', 'UserSettings'] });
}
function roleSql(name, password, tables) {
  const grants = Object.entries(tables).map(([table, cols]) => [table, cols.map(L.C).join(', ')]);
  if (L.kind === 'pg') {
    L.sql(`DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='${name}') THEN CREATE ROLE ${name} LOGIN PASSWORD '${password}'; END IF; END $$`);
    L.sql(`GRANT CONNECT ON DATABASE "Implem.Pleasanter" TO ${name}`);
    L.sql(`GRANT USAGE ON SCHEMA "Implem.Pleasanter" TO ${name}`);
    for (const [table, cols] of grants) { L.sql(`GRANT SELECT (${cols}) ON ${L.T(table)} TO ${name}`); }
  } else if (L.kind === 'mssql') {
    L.sql(`IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name='${name}') CREATE LOGIN ${name} WITH PASSWORD='${password}', CHECK_POLICY=OFF`);
    L.sql(`IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name='${name}') CREATE USER ${name} FOR LOGIN ${name}`);
    for (const [table, cols] of grants) { L.sql(`GRANT SELECT ON ${L.T(table)} (${cols}) TO ${name}`); }
  } else {
    L.sql(`CREATE USER IF NOT EXISTS '${name}'@'%' IDENTIFIED BY '${password}'`);
    for (const [table, cols] of grants) { L.sql(`GRANT SELECT (${cols}) ON \`Implem.Pleasanter\`.\`${table}\` TO '${name}'@'%'`); }
  }
}
function connString(role, password) {
  const db = `${PFX}-${L.kind}-db`;
  if (L.kind === 'pg') { return `Server=${db};Database=Implem.Pleasanter;UID=${role};PWD=${password};Search Path='"Implem.Pleasanter"'`; }
  if (L.kind === 'mssql') { return `Server=${db},1433;Database=Implem.Pleasanter;UID=${role};PWD=${password};TrustServerCertificate=True`; }
  return `Server=${db};Database=Implem.Pleasanter;UID=${role};PWD=${password}`;
}

// ---- ラッパー（Docker、Linux）----
let certB64;
function certificate() {
  if (certB64) { return certB64; }
  const dir = path.join(W, 'wrapper-cert');
  fs.mkdirSync(dir, { recursive: true });
  const run = (...a) => execFileSync('openssl', a, { stdio: 'ignore' });
  run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', path.join(dir, 'k.pem'), '-out', path.join(dir, 'c.pem'), '-days', '2', '-subj', '/CN=vv213 oauth');
  run('pkcs12', '-export', '-inkey', path.join(dir, 'k.pem'), '-in', path.join(dir, 'c.pem'), '-out', path.join(dir, 'c.pfx'), '-passout', 'pass:');
  certB64 = fs.readFileSync(path.join(dir, 'c.pfx')).toString('base64');
  return certB64;
}
function startWrapper(accessRules, { role = 'vv213_reader', logLevel = 'Information', modes = ['ApiKey', 'Password'], extra = {}, name = `${PFX}-wrapper`, port = PORT, passwordLogin = { Provider: 'Local', MaxAttemptsPerIp: 1000, MaxAttemptsPerLoginId: 1000, MaxAttemptsPerLoginIdAndIp: 100 }, keepFiles = false } = {}) {
  const dir = path.join(W, 'wrapper');
  if (!keepFiles) { fs.rmSync(path.join(dir, 'App_Data', 'Wrapper'), { recursive: true, force: true }); }
  fs.mkdirSync(path.join(dir, 'App_Data', 'Parameters'), { recursive: true });
  const g = {
    Enabled: true, Issuer: ISSUER, PleasanterUrl: `http://${PFX}-${L.kind}-app:8080/`, TenantId: 1, AllowDevelopmentHttp: true,
    SigningCertificateBase64: certificate(), EncryptionCertificateBase64: certificate(),
    Clients: [{ ClientId: 'vv213', DisplayName: 'vv213 test', RedirectUris: [CALLBACK] }],
    PleasanterSession: { AllowInternalHttp: true }, LoginModes: modes, PasswordLogin: passwordLogin,
    AccessRules: accessRules, ...extra
  };
  fs.writeFileSync(path.join(dir, 'App_Data', 'Parameters', 'General.json'), JSON.stringify(g));
  const rds = { Dbms: { pg: 'PostgreSQL', mssql: 'SQLServer', mysql: 'MySQL' }[L.kind], Provider: 'Local', UserConnectionString: connString(role, role === 'vv213_reader' ? S.ROLE_READER_PW : S.ROLE_NOGROUP_PW), PasswordConnectionString: connString('vv213_pw', S.ROLE_PW_PW), SqlCommandTimeOut: 30 };
  fs.writeFileSync(path.join(dir, 'App_Data', 'Parameters', 'Rds.json'), JSON.stringify(rds));
  try { docker('rm', '-f', name); } catch { /* なし */ }
  docker('run', '-d', '--name', name, '--network', NET, '-p', `127.0.0.1:${port}:8080`, '-v', `${dir}:/app`, '-w', '/app',
    '-e', 'ASPNETCORE_ENVIRONMENT=Development', '-e', 'ASPNETCORE_URLS=http://0.0.0.0:8080', '-e', 'DOTNET_CLI_TELEMETRY_OPTOUT=1',
    '-e', `Logging__LogLevel__Default=${logLevel}`, 'mcr.microsoft.com/dotnet/sdk:10.0', 'dotnet', 'VehicleVision.PleasanterTools.McpOAuthWrapper.dll');
}
async function waitWrapper() {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(target.base + 'health/live'); if (r.ok) { return; } } catch { /* 待つ */ }
    await new Promise(r => setTimeout(r, 1000));
  }
  throw new Error('wrapper did not start: ' + logs().slice(-2000));
}
const logs = (name = `${PFX}-wrapper`) => { const r = spawnSync('docker', ['logs', name], { encoding: 'utf8', env: ENV }); return (r.stdout || '') + (r.stderr || ''); };
const wrapper = async (rules, opts) => { startWrapper(rules, opts); await waitWrapper(); };

// ---- OAuth クライアント ----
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
    for (let i = 0; i < 12; i++) {
      const res = await fetch(url.startsWith('http') ? url : target.base.replace(/\/$/, '') + url, { redirect: 'manual', ...init, headers: { cookie: this.header(), ...target.headers, ...(init.headers || {}) } });
      this.store(res);
      if (res.status !== 429) { return res; }
      await new Promise(r => setTimeout(r, 10000));
    }
    throw new Error('429 が続きました');
  }
  async post(url, form) { return this.req(url, { method: 'POST', headers: { ...target.headers, 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(form).toString() }); }
}
const decode = s => s.replace(/&#x([0-9A-F]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16))).replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(+d)).replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>');
const hidden = (html, name) => decode((html.match(new RegExp(`name="${name}"[^>]*value="([^"]*)"`)) || [])[1] || '');
const alertText = html => { const m = html.match(/role="alert">([\s\S]*?)<\/div>/); return m ? decode(m[1]).trim() : ''; };
const verifier = 'v'.repeat(43);
const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
const authorizeUrl = () => `${target.base}connect/authorize?` + new URLSearchParams({ client_id: 'vv213', response_type: 'code', redirect_uri: CALLBACK, scope: 'mcp offline_access', state: 'st', code_challenge: challenge, code_challenge_method: 'S256', resource: ISSUER + 'mcp' });
const DENIED = 'このアカウントはラッパーを利用できません。管理者へ確認してください。';

// mode: 'key'（API キーモード。keyMode: personal|shared）または 'pw'（ID／パスワードモード）。
async function login(loginId, { mode = 'key', keyMode = 'personal' } = {}) {
  const b = new Browser();
  const res = await b.req(authorizeUrl());
  const html = await res.text();
  const form = { __RequestVerificationToken: hidden(html, '__RequestVerificationToken'), requestTicket: hidden(html, 'requestTicket'), decision: 'login' };
  let action;
  if (mode === 'pw') {
    action = decode((html.match(/<form[^>]*action="([^"]*account\/password[^"]*)"/) || [])[1] || '');
    form.loginId = loginId; form.password = S.USER_PW;
  } else {
    action = decode((html.match(/<form[^>]*action="([^"]*account\/login[^"]*)"/) || [])[1] || '');
    form.apiKey = one(`SELECT ${L.C('ApiKey')} FROM ${L.T('Users')} WHERE ${L.C('LoginId')} = '${q(loginId)}'`); form.keyMode = keyMode;
  }
  const post = await b.post(action, form);
  const body = await post.text();
  return { b, html: body, consent: /name="ticket"/.test(body), alert: alertText(body) };
}
async function approve(r) {
  const action = decode((r.html.match(/<form[^>]*action="([^"]*account\/consent[^"]*)"/) || [])[1] || '');
  const post = await r.b.post(action, { __RequestVerificationToken: hidden(r.html, '__RequestVerificationToken'), requestTicket: hidden(r.html, 'requestTicket'), ticket: hidden(r.html, 'ticket'), decision: 'approve' });
  const step = await r.b.req(post.headers.get('location'));
  const loc = new URL(step.headers.get('location'));
  const code = loc.searchParams.get('code');
  if (!code) { return { error: loc.searchParams.get('error') }; }
  const tokenRes = await fetch(target.base + 'connect/token', { method: 'POST', headers: { ...target.headers, 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'authorization_code', client_id: 'vv213', code, redirect_uri: CALLBACK, code_verifier: verifier, resource: ISSUER + 'mcp' }).toString() });
  const tokens = JSON.parse(await tokenRes.text());
  return { access: tokens.access_token, refresh: tokens.refresh_token };
}
const mcp = async access => {
  const res = await fetch(target.base + 'mcp', { method: 'POST', headers: { ...target.headers, 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: 'Bearer ' + access },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'vv213', version: '1' } } }) });
  const text = await res.text();
  return { status: res.status, text };
};
const refresh = async token => {
  const res = await fetch(target.base + 'connect/token', { method: 'POST', headers: { ...target.headers, 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'refresh_token', client_id: 'vv213', refresh_token: token }).toString() });
  return { status: res.status, text: await res.text() };
};
const sleep = ms => new Promise(r => setTimeout(r, ms));
// 結果: 通る人の一覧（'+'）と拒否の一覧
async function who(users, opts) {
  const result = {};
  for (const u of users) {
    const r = await login(u, opts);
    result[u] = r.consent ? '+' : (r.alert === DENIED ? '-' : '?' + r.alert.slice(0, 30));
  }
  return result;
}
const short = o => Object.entries(o).map(([k, v]) => `${k.replace('vva_', '')}${v}`).join(' ');
const expectAll = (name, got, want) => {
  const ok = Object.entries(want).every(([k, v]) => got['vva_' + k] === v);
  check(name, ok, short(got));
};

async function run() {
  const { ids: I, depts } = loadIds();
  const people = ['vva_alice', 'vva_bob', 'vva_carol', 'vva_dave', 'vva_erin'];
  for (const mode of ['key', 'pw']) {
    const label = mode === 'key' ? '[A: API キー]' : '[B: ID/パスワード]';
    const o = { mode };
    // QUICK=1 のときは、ID／パスワードモードでは入れ子のグループと、拒否が許可に勝つ場合だけ確かめる（OAuth の入口の制限で時間がかかるため）。
    const skip = mode === 'pw' && process.env.QUICK === '1';
    const expectT = async (name, thunk, want) => { if (!skip || /入れ子|勝つ|循環/.test(name)) { expectAll(name, await thunk(), want); } };
    await wrapper({ Deny: { UserIds: [Number(I.vva_alice)] } });
    await expectT(`${label} ユーザーの拒否: alice だけ拒否`, () => who(people, o), { alice: '-', bob: '+', carol: '+', dave: '+', erin: '+' });
    await wrapper({ Deny: { DeptIds: [Number(depts.A)] } });
    await expectT(`${label} 組織の拒否: 組織 A（alice・dave）が拒否`, () => who(people, o), { alice: '-', bob: '+', carol: '+', dave: '-', erin: '+' });
    await wrapper({ Allow: { DeptIds: [Number(depts.C)] } });
    await expectT(`${label} 組織の許可: 組織 C（carol）だけ許可。組織なし（erin）は一致しない`, () => who(people, o), { alice: '-', bob: '-', carol: '+', dave: '-', erin: '-' });
    await wrapper({ Deny: { GroupIds: [Number(I.vva_G10)] } });
    await expectT(`${label} 入れ子のグループの拒否: G10 → G11 → G12。alice（G12 の所属）と bob（組織 B が G11 の所属）が拒否`, () => who(people, o), { alice: '-', bob: '-', carol: '+', dave: '+', erin: '+' });
    await wrapper({ Allow: { GroupIds: [Number(I.vva_G10)] } });
    await expectT(`${label} 入れ子のグループの許可: G10 の配下（alice・bob）だけ許可`, () => who(people, o), { alice: '+', bob: '+', carol: '-', dave: '-', erin: '-' });
    await wrapper({ Allow: { GroupIds: [Number(I.vva_G10)] }, Deny: { DeptIds: [Number(depts.B)] } });
    await expectT(`${label} 拒否が許可に勝つ: G10 を許可・組織 B を拒否 → bob は拒否、alice は許可`, () => who(people, o), { alice: '+', bob: '-' });
    await wrapper({ Deny: { GroupIds: [Number(I.vva_GA)] } });
    await expectT(`${label} 循環（GA ⇄ GB）でも止まる: GB の所属の dave は GA の拒否に当たる`, () => who(people, o), { alice: '+', dave: '-', carol: '+' });
    await wrapper({ Deny: { GroupIds: [Number(I.vva_G99)] } });
    await expectT(`${label} ChildGroup = true の行（展開の写し）だけに載った erin には効かない`, () => who(people, o), { erin: '+' });
    await wrapper({ Deny: { GroupIds: [Number(I.vva_G99)] }, MaxGroupDepth: 1 });
    await expectT(`${label} 深さの上限を超える alice（3 階層）は安全側で拒否。上限に収まる carol は通る`, () => who(people, o), { alice: '-', carol: '+' });
    await wrapper({ Deny: { TenantIds: [1] } });
    await expectT(`${label} テナントの拒否: 全員拒否`, () => who(people, o), { alice: '-', bob: '-', carol: '-', dave: '-', erin: '-' });
    await wrapper({ Allow: { TenantIds: [1] } });
    await expectT(`${label} テナントの許可: 全員通る`, () => who(people, o), { alice: '+', carol: '+' });
    await wrapper({});
    await expectT(`${label} 規則なし: 全員通る`, () => who(people, o), { alice: '+', bob: '+', carol: '+', dave: '+', erin: '+' });
  }
  // グループの権限がないロールで、グループの規則を使わないときは動く／使うと失敗（通さない）
  await wrapper({ Deny: { UserIds: [Number(I.vva_alice)] } }, { role: 'vv213_nogroup' });
  expectAll('[最小権限] DeptId・グループ表の権限がないロールで、ユーザーの規則だけなら動く', await who(people, { mode: 'key' }), { alice: '-', bob: '+' });
  await wrapper({ Deny: { GroupIds: [Number(I.vva_G10)] } }, { role: 'vv213_nogroup' });
  const failClosed = await who(['vva_carol'], { mode: 'key' });
  check('[最小権限] グループの規則があるのに権限がないときは、通さない（許可画面へ進まない）', failClosed.vva_carol !== '+', short(failClosed));
  // 共通アカウント
  await wrapper({ Deny: { UserIds: [Number(I.vva_shared)] } }, { extra: { SharedApiKeyUserId: Number(I.vva_shared) } });
  expectAll('[共通] 共通アカウントが拒否なら、共通を選んだ carol は拒否。個人を選べば通る', { vva_carol: (await who(['vva_carol'], { mode: 'key', keyMode: 'shared' })).vva_carol, vva_erin: (await who(['vva_erin'], { mode: 'key', keyMode: 'personal' })).vva_erin }, { carol: '-', erin: '+' });
  await wrapper({ Deny: { UserIds: [Number(I.vva_carol)] } }, { extra: { SharedApiKeyUserId: Number(I.vva_shared) } });
  expectAll('[共通] 本人（carol）が拒否なら、共通を選んでも拒否（本人と主体の両方を判定）', await who(['vva_carol'], { mode: 'key', keyMode: 'shared' }), { carol: '-' });
  const lg = logs();
  check('[共通] ログに対象（login/owner）の区別が残る', /対象 login/.test(lg));
}


// ---- ログイン再利用モード（D）。Pleasanter でログインした利用者の Cookie を、ブラウザーの代わりにラッパーへ渡す ----
// nginx で同一ホストにはしない（Cookie を直接渡す）。ラッパーは、その Cookie を実際の Pleasanter の POST /api/users/get へ渡して本人を確かめる。
async function loginD(loginId) {
  const pleasanter = new L.Session();
  await pleasanter.login(loginId, S.USER_PW);
  const b = new Browser();
  for (const [k, v] of pleasanter.jar) { b.jar.set(k, v); }
  const start = await b.req(authorizeUrl());
  const landing = start.headers.get('location') || '';
  const page = await b.req(landing);
  const html = await page.text();
  return { b, html, status: page.status, consent: /name="ticket"/.test(html), alert: alertText(html) };
}
async function whoD(users) {
  const result = {};
  for (const u of users) {
    const r = await loginD(u);
    result[u] = r.consent ? '+' : (r.alert === DENIED ? '-' : '?' + r.alert.slice(0, 30));
  }
  return result;
}

async function runD() {
  const { ids: I, depts } = loadIds();
  const people = ['vva_alice', 'vva_bob', 'vva_carol', 'vva_dave', 'vva_erin'];
  const D = { modes: ['PleasanterSession'] };
  await wrapper({}, D);
  expectAll('[D: ログイン再利用] 規則なし: 全員が同意画面へ進む（本体の Cookie の本人確認が通る）', await whoD(people), { alice: '+', bob: '+', carol: '+', dave: '+', erin: '+' });
  await wrapper({ Deny: { UserIds: [Number(I.vva_alice)] } }, D);
  expectAll('[D] ユーザーの拒否: alice だけ拒否', await whoD(people), { alice: '-', bob: '+', carol: '+' });
  await wrapper({ Deny: { DeptIds: [Number(depts.A)] } }, D);
  expectAll('[D] 組織の拒否: 組織 A（alice・dave）が拒否', await whoD(people), { alice: '-', bob: '+', carol: '+', dave: '-' });
  await wrapper({ Deny: { GroupIds: [Number(I.vva_G10)] } }, D);
  expectAll('[D] 入れ子のグループの拒否: alice（G12）と bob（組織 B が G11）が拒否', await whoD(people), { alice: '-', bob: '-', carol: '+', dave: '+' });
  await wrapper({ Allow: { GroupIds: [Number(I.vva_G10)] }, Deny: { DeptIds: [Number(depts.B)] } }, D);
  expectAll('[D] 拒否が許可に勝つ: G10 を許可・組織 B を拒否 → bob は拒否、alice は許可', await whoD(people), { alice: '+', bob: '-', carol: '-' });
  // 通信中の 403（ログイン再利用モードで発行したトークン）
  await wrapper({ Deny: { GroupIds: [Number(I.vva_G99)] } }, D);
  const r = await loginD('vva_carol');
  const t = await approve(r);
  check('[D] 許可の状態でトークンと MCP が通る', t.access && (await mcp(t.access)).status === 200);
  const carol = one(`SELECT ${L.C('UserId')} FROM ${L.T('Users')} WHERE ${L.C('LoginId')} = 'vva_carol'`);
  L.sql(`INSERT INTO ${L.T('GroupMembers')} (${['GroupId', 'DeptId', 'UserId', 'ChildGroup', 'Creator', 'Updator'].map(L.C).join(',')}) VALUES (${I.vva_G99}, 0, ${carol}, ${L.BOOL(false)}, 1, 1)`);
  const m = await mcp(t.access);
  check('[D] 拒否へ変えた直後の通信が 403（保持なし）', m.status === 403, `status ${m.status}`);
  L.sql(`DELETE FROM ${L.T('GroupMembers')} WHERE ${L.C('GroupId')} = ${I.vva_G99} AND ${L.C('UserId')} = ${carol}`);
  const lg = logs();
  check('[D] ログにパスワード・Cookie・ログイン ID が出ない', ![S.USER_PW, 'vva_alice', 'vva_carol'].some(x => lg.includes(x)));
}

async function secrets() {
  const { ids: I } = loadIds();
  // 規則あり・Trace 以外（API キーモードの既知の Trace ログは #238）。Information で確認する。
  await wrapper({ Deny: { UserIds: [Number(I.vva_alice)] } }, { modes: ['ApiKey', 'Password'], logLevel: 'Information' });
  const r = await login('vva_alice', { mode: 'key' });
  const rp = await login('vva_alice', { mode: 'pw' });
  const ok = await login('vva_carol', { mode: 'pw' });
  const t = await approve(ok);
  check('許可された人はトークンと MCP を使える', t.access && (await mcp(t.access)).status === 200);
  const text = logs();
  const key = one(`SELECT ${L.C('ApiKey')} FROM ${L.T('Users')} WHERE ${L.C('LoginId')} = 'vva_alice'`);
  const bad = [S.USER_PW, key, 'vva_alice', 'vva_carol', crypto.createHash('sha512').update(S.USER_PW).digest('hex')].filter(x => text.includes(x));
  check('ログ（Information）にパスワード・ハッシュ・API キー・ログイン ID が出ない', bad.length === 0, bad.map(x => x.slice(0, 4) + '…').join(','));
  check('ログに拒否の分類と数値の UserId が残る', /許可・拒否リストにより接続を拒否しました（地点 consent、モード ApiKey、対象 login、分類 DeniedUser、UserId \d+、KeyOwnerId \d+）/.test(text) && /モード Password/.test(text));
  check('拒否の画面は理由・分類・ID・キーを含まない', r.alert === DENIED && rp.alert === DENIED && !/Denied|UserId|vva_/.test(r.html + rp.html) && !r.html.includes(key));
  // 理由が違っても同じ画面（ユーザー・組織・許可の外）
  const htmls = [];
  for (const rules of [{ Deny: { UserIds: [Number(I.vva_alice)] } }, { Deny: { DeptIds: [1] } }, { Allow: { UserIds: [999999] } }]) {
    await wrapper(rules);
    htmls.push(alertText((await login('vva_alice', { mode: 'pw' })).html));
  }
  check('拒否の理由（利用者・組織・許可の外）が違っても、利用者に見える文言は同じ', htmls[0] === DENIED && htmls[1] === DENIED && htmls[2] === DENIED, htmls.map(h => h.slice(0, 6)).join('|'));
  const stateDir = path.join(W, 'wrapper', 'App_Data', 'Wrapper'); const files = [];
  const walk = d => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); e.isDirectory() ? walk(p) : files.push(p); } };
  walk(stateDir);
  const stateLeaks = files.filter(f => { const c = fs.readFileSync(f).toString('latin1'); return c.includes(S.USER_PW) || c.includes(key); });
  check('OAuth の状態にパスワード・API キーが残らない', stateLeaks.length === 0, `${files.length} ファイル`);
}

// 反映の時間: 拒否へ変えてから 403 になるまで、許可へ戻してから通るまで
async function reflect() {
  const { ids: I } = loadIds();
  for (const cacheSeconds of [0, 10]) {
    await wrapper({ Deny: { GroupIds: [Number(I.vva_G99)] }, CacheSeconds: cacheSeconds });
    const r = await login('vva_carol', { mode: 'pw' });
    const t = await approve(r);
    check(`[反映 CacheSeconds=${cacheSeconds}] 許可の状態で MCP が通る`, (await mcp(t.access)).status === 200);
    const carol = one(`SELECT ${L.C('UserId')} FROM ${L.T('Users')} WHERE ${L.C('LoginId')} = 'vva_carol'`);
    // 通信が通るあいだに保持させるため、一度呼んでから変更する
    L.sql(`INSERT INTO ${L.T('GroupMembers')} (${['GroupId', 'DeptId', 'UserId', 'ChildGroup', 'Creator', 'Updator'].map(L.C).join(',')}) VALUES (${I.vva_G99}, 0, ${carol}, ${L.BOOL(false)}, 1, 1)`);
    const start = Date.now();
    let denied = null;
    for (let i = 0; i < 400 && denied === null; i++) {
      const m = await mcp(t.access);
      if (m.status === 403) { denied = { ms: Date.now() - start, body: m.text }; } else { await sleep(250); }
    }
    check(`[反映 CacheSeconds=${cacheSeconds}] 拒否へ変えると通信が 403 になる`, denied !== null, denied ? `${denied.ms} ms` : '');
    if (denied) {
      check(`[反映 CacheSeconds=${cacheSeconds}] 403 の本文は理由・ID を含まない`, !/Denied|vva_|UserId/.test(denied.body) && denied.body.includes('ラッパーを利用できません') || denied.body.includes('\\u'), denied.body.slice(0, 120));
      const rf = await refresh(t.refresh);
      check(`[反映 CacheSeconds=${cacheSeconds}] 拒否の間は更新トークンも invalid_grant`, rf.status === 400 && /invalid_grant/.test(rf.text));
    }
    L.sql(`DELETE FROM ${L.T('GroupMembers')} WHERE ${L.C('GroupId')} = ${I.vva_G99} AND ${L.C('UserId')} = ${carol}`);
    const back = Date.now();
    let allowed = null;
    for (let i = 0; i < 400 && allowed === null; i++) {
      const m = await mcp(t.access);
      if (m.status === 200) { allowed = Date.now() - back; } else { await sleep(250); }
    }
    check(`[反映 CacheSeconds=${cacheSeconds}] 許可へ戻すと通る`, allowed !== null, allowed === null ? '' : `${allowed} ms`);
    console.log(`反映時間 CacheSeconds=${cacheSeconds}: 拒否 ${denied && denied.ms} ms、許可へ戻して ${allowed} ms`);
  }
}

async function perf() {
  const { ids: I } = loadIds();
  const cases = [
    ['規則なし', {}],
    ['ユーザーの規則だけ', { Deny: { UserIds: [999999] } }],
    ['グループの規則（入れ子 3 階層・保持なし）', { Deny: { GroupIds: [Number(I.vva_G10)] } }],
    ['グループの規則（保持 30 秒）', { Deny: { GroupIds: [Number(I.vva_G10)] }, CacheSeconds: 30 }],
  ];
  for (const [name, rules] of cases) {
    await wrapper(rules);
    const r = await login('vva_carol', { mode: 'pw' });
    const t = await approve(r);
    for (let i = 0; i < 20; i++) { await mcp(t.access); }
    const times = [];
    for (let i = 0; i < 200; i++) { const s = process.hrtime.bigint(); const m = await mcp(t.access); times.push(Number(process.hrtime.bigint() - s) / 1e6); if (m.status !== 200) { throw new Error('status ' + m.status); } }
    times.sort((a, b) => a - b);
    console.log(`PERF ${L.kind} ${name}: p50 ${times[100].toFixed(1)} ms、p95 ${times[190].toFixed(1)} ms、平均 ${(times.reduce((a, b) => a + b, 0) / times.length).toFixed(1)} ms（200 回、initialize）`);
  }
}

// 別のスクリプト（redis.cjs など）から部品として使うときは、main を動かさない。
if (require.main !== module) {
  module.exports = { L, S, W, PFX, PORT, ISSUER, NET, target, check, checks, docker, startWrapper, waitWrapper, logs, wrapper, Browser, decode, hidden, alertText, authorizeUrl, DENIED, login, approve, mcp, refresh, sleep, who, short, one, q, loadIds, connString, ENV };
} else (async () => {
  const cmd = process.argv[4];
  if (cmd === 'rund') { await runD(); } else if (cmd === 'roles') { roles(); } else if (cmd === 'setup') { await setup(); } else if (cmd === 'run') { await run(); await secrets(); await reflect(); } else if (cmd === 'rest') { await secrets(); await reflect(); } else if (cmd === 'perf') { await perf(); } else if (cmd === 'dbg') { await wrapper({}); const r = await login('vva_carol', { mode: 'pw' }); const t = await approve(r); const m = await mcp(t.access); console.log(m.status, m.text.slice(0, 300), JSON.stringify(t).slice(0, 60)); } else { console.log('usage: setup | run | perf'); }
  if (checks.length) {
    const ng = checks.filter(c => !c[1]);
    console.log(`\n${checks.length - ng.length}/${checks.length} 件が合格`);
    if (ng.length) { console.log('不合格:', ng.map(c => c[0]).join(' / ')); process.exitCode = 1; }
  }
})().catch(e => { console.error(e); process.exit(1); });
