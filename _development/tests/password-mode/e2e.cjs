// ID／パスワードモードの通し確認（#216）。Pleasanter 実機（Docker）の Users を、Docker 上のラッパー（Linux）が照合する。
// 使い方（作業ディレクトリーは git 管理外の temp 配下）:
//   node e2e.cjs <workdir> <pg|mssql|mysql> setup     管理者のパスワード変更、検証用の利用者の作成（本体が作る＝本体のハッシュ）、DB の最小権限ロールの作成
//   node e2e.cjs <workdir> <pg|mssql|mysql> local     ローカルの照合（Provider=Local）。分離した読み取り資格情報（PasswordConnectionString）で動かす
//   node e2e.cjs <workdir> pg ldap                    LDAP のみ（LDAPS）／LDAP+Local／StartTLS／証明書の検証／LDAP 停止中／ユーザーの状態
//   node e2e.cjs <workdir> pg limit                   試行制限
//   node e2e.cjs <workdir> <pg|mssql|mysql> apikey    API キーモードのログインと、Trace ログ・状態に API キーが残らないこと（#238）
//   node e2e.cjs <workdir> pg totp                    PasswordLogin:Totp の Enabled・AllowUnregistered（#239）。登録済み・未登録・登録状況を読めない場合
//   node e2e.cjs <workdir> pg config                  起動時の設定の検査（#352）。綴りの違うキー・型違いで起動を拒否し、正しい設定なら起動する
//   node e2e.cjs <workdir> pg autoissueldap           LDAP で照合した利用者の自動発行（#415。ldap-up.sh の後）
//   node e2e.cjs <workdir> pg autoissueidp            OIDC・SAML（Keycloak）のログインの自動発行（#415）。vv216-keycloak を起動して使う
//   node e2e.cjs <workdir> pg apikeytotp              API キーモードの 2 段階目（#298、#415）。秘密は Pleasanter が登録画面で発行したものを使う（PLAYWRIGHT_CORE が必要）
//   node e2e.cjs <workdir> <pg|mssql|mysql> autoissue               ログイン中の API キーの自動発行（#388、#396）。発行・拒否リスト・API 禁止・既存のキーの不変・キーの非露出・証左
// 前提: up.sh（DB・Pleasanter）、ldap-up.sh（OpenLDAP。ldap のとき）、dotnet publish -c Release -o <workdir>/wrapper を済ませる。
// 出力にパスワード・ハッシュ・キーの値は含めない。
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const L = require('./lib.cjs');

const W = L.workdir;
const ENV = { ...process.env, MSYS_NO_PATHCONV: '1' };
const docker = (...a) => execFileSync('docker', a, { encoding: 'utf8', env: ENV, stdio: ['ignore', 'pipe', 'pipe'] });
const PORT = 18216;
const ISSUER = `http://127.0.0.1:${PORT}/`;
const CALLBACK = 'http://127.0.0.1:18299/callback';
const checks = [];
const check = (name, ok, detail = '') => { checks.push([name, ok]); console.log(ok ? 'OK  ' : 'NG  ', name, detail); };

// 試験用の秘密（利用者のパスワード・ロールのパスワード）。初回に乱数で作り、workdir の users.env に置く。
const usersEnvFile = path.join(W, 'users.env');
function userSecrets() {
  const keys = ['LOCAL_PW', 'LDAPLOCAL_PW', 'ROLE_READER_PW', 'ROLE_PW_PW', 'ROLE_TOTP_PW', 'ROLE_AUTOREAD_PW', 'ROLE_ISSUER_PW'];
  const r = () => 'Aa1!' + crypto.randomBytes(12).toString('hex');
  // TOTP の種（Base32 の 32 文字。本体と同じ形式）。既存の users.env に無い値だけを足す。
  const seed = () => Array.from(crypto.randomBytes(32), x => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[x % 32]).join('');
  const current = fs.existsSync(usersEnvFile) ? L.readEnv(usersEnvFile) : {};
  const missing = [...keys.filter(k => !current[k]).map(k => `${k}=${r()}`), ...(current.TOTP_SEED ? [] : [`TOTP_SEED=${seed()}`]),
    ...(current.AUTO_HMAC_HEX ? [] : [`AUTO_HMAC_HEX=${crypto.randomBytes(32).toString('hex')}`])];
  if (missing.length) {
    const prefix = fs.existsSync(usersEnvFile) && !fs.readFileSync(usersEnvFile, 'utf8').endsWith('\n') ? '\n' : '';
    fs.appendFileSync(usersEnvFile, prefix + missing.join('\n') + '\n');
  }
  return L.readEnv(usersEnvFile);
}
const S = userSecrets();
const ldapSecrets = () => L.readEnv(path.join(W, 'ldap.env'));

const users = {
  // [loginId, 状態の設定（SQL の SET 句）, API キーを作るか]
  vvlocal1: { key: true }, vvlocal2: { key: true, set: 'Disabled', value: true }, vvlocal3: { key: true, set: 'Lockout', value: true },
  vvlocal4: { key: true, set: 'LoginExpirationLimit', value: "'2000-01-01'" }, vvlocal5: { key: false },
  vvlocal6: { key: true, blank: true }, vvlocal7: { key: true, settings: '{"DisableApi":true}' },
  vvlocal8: { key: true, set: 'PasswordExpirationTime', value: "'2000-01-01'" }, vvlocal9: { key: true },
  ldapuser1: { key: true, blank: true }, ldapuser22: { key: true, ldapLocal: true }, ['dom\\ldapuser3']: { key: true, blank: true },
  vvtotp1: { key: true }, vvtotp2: { key: true },
  // 自動発行の試験（autoissue）。キーは未発行。vvauto2 は拒否リスト、vvauto3 は API 禁止（UserSettings）の対象。
  vvauto1: { key: false }, vvauto2: { key: false }, vvauto3: { key: false, settings: '{"DisableApi":true}' }
};

async function setup() {
  const adm = new L.Session();
  await adm.login('Administrator', 'pleasanter');
  await adm.post('/users/changepasswordatlogin', { Users_LoginId: 'Administrator', Users_Password: 'pleasanter', Users_ChangedPassword: L.secrets.ADMIN_NEW_PASSWORD, Users_ChangedPasswordValidator: L.secrets.ADMIN_NEW_PASSWORD, ControlId: 'ChangePasswordAtLogin' });
  await adm.post('/users/createapikey', { ControlId: 'CreateApiKey' });
  const adminKey = L.sql(`SELECT ${L.C('ApiKey')} FROM ${L.T('Users')} WHERE ${L.C('UserId')} = 1`);
  for (const [loginId, def] of Object.entries(users)) {
    const password = def.ldapLocal ? S.LDAPLOCAL_PW : S.LOCAL_PW;
    const r = await L.apiPost('/api/users/create', { ApiKey: adminKey, LoginId: loginId, Name: loginId, Password: password, MailAddress: `${loginId.replace(/\\/g, '_')}@example.invalid`, TenantId: 1 });
    console.log('作成', loginId, r.json && r.json.StatusCode);
    if (def.key) {
      const s = new L.Session();
      await s.login(loginId, password);
      await s.post('/users/createapikey', { ControlId: 'CreateApiKey' });
    }
  }
  // 状態の設定（SQL）。LDAP が作る行と同じく、Password が空の行も作る。
  const t = L.T('Users'), q = s => s.replace(/'/g, "''");
  for (const [loginId, def] of Object.entries(users)) {
    const where = `${L.C('LoginId')} = '${q(loginId)}'`;
    if (def.set) { L.sql(`UPDATE ${t} SET ${L.C(def.set)} = ${typeof def.value === 'boolean' ? L.BOOL(def.value) : def.value} WHERE ${where}`); }
    if (def.blank) { L.sql(`UPDATE ${t} SET ${L.C('Password')} = '' WHERE ${where}`); }
    if (def.settings) { L.sql(`UPDATE ${t} SET ${L.C('UserSettings')} = '${def.settings}' WHERE ${where}`); }
  }
  roles();
  console.log('setup 完了');
}

function roles() {
  // 最小権限のロール。ほかのモードの読み取り（9 列）と、Password などの読み取り（6 列）を分ける。
  const reader = ['TenantId', 'UserId', 'LoginId', 'ApiKey', 'Disabled', 'Lockout', 'LoginExpirationLimit', 'LoginExpirationPeriod', 'LastLoginTime'];
  const pw = ['TenantId', 'UserId', 'LoginId', 'Password', 'PasswordExpirationTime', 'UserSettings'];
  roleSql('vv216_reader', S.ROLE_READER_PW, reader);
  grantContractSettings('vv216_reader');
  roleSql('vv216_pw', S.ROLE_PW_PW, pw);
  // 2 段階目（PasswordLogin:Totp）の登録状況・種の読み取り専用。TotpConnectionString で渡し、ほかの読み取りと資格情報を分ける。
  roleSql('vv216_totp', S.ROLE_TOTP_PW, ['TenantId', 'UserId', 'SecretKey', 'EnableSecretKey']);
  autoIssueRoles();
}

// 自動発行（autoissue）用。読み取り（UserConnectionString）は、発行の判定に使う列（Users・Tenants・Groups 系）だけを SELECT でき、
// 書き込み用（vv216_issuer）は Users の TenantId・UserId・ApiKey の SELECT と、ApiKey・UpdatedTime の UPDATE だけ。2 つは別の DB ユーザー。
function grantColumns(privilege, table, columns, name) {
  const cols = columns.map(L.C).join(', ');
  if (L.kind === 'mssql') { L.sql(`GRANT ${privilege} ON [${table}] (${cols}) TO ${name}`); }
  else if (L.kind === 'mysql') { L.sql(`GRANT ${privilege} (${cols}) ON \`Implem.Pleasanter\`.\`${table}\` TO '${name}'@'%'`); }
  else { L.sql(`GRANT ${privilege} (${cols}) ON ${L.T(table)} TO ${name}`); }
}

function autoIssueRoles() {
  roleSql('vv216_autoread', S.ROLE_AUTOREAD_PW, ['TenantId', 'UserId', 'DeptId', 'LoginId', 'ApiKey', 'Disabled', 'Lockout', 'LoginExpirationLimit', 'LoginExpirationPeriod', 'LastLoginTime', 'UserSettings', 'AllowApi', 'TimeZone']);
  grantColumns('SELECT', 'Tenants', ['TenantId', 'DisableApi', 'ContractSettings', 'ContractDeadline'], 'vv216_autoread');
  grantColumns('SELECT', 'Groups', ['GroupId', 'TenantId', 'Disabled'], 'vv216_autoread');
  grantColumns('SELECT', 'GroupChildren', ['GroupId', 'ChildId'], 'vv216_autoread');
  grantColumns('SELECT', 'GroupMembers', ['GroupId', 'DeptId', 'UserId', 'ChildGroup'], 'vv216_autoread');
  roleSql('vv216_issuer', S.ROLE_ISSUER_PW, ['TenantId', 'UserId', 'ApiKey']);
  grantColumns('UPDATE', 'Users', ['ApiKey', 'UpdatedTime'], 'vv216_issuer');
}

// テナントの許可 IP アドレスの確認で読む列（#450）。
function grantContractSettings(name) {
  const cols = ['TenantId', 'ContractSettings'].map(L.C).join(', ');
  if (L.kind === 'pg') {
    L.sql(`GRANT SELECT (${cols}) ON ${L.T('Tenants')} TO ${name}`);
  } else if (L.kind === 'mssql') {
    L.sql(`GRANT SELECT ON ${L.T('Tenants')} (${cols}) TO ${name}`);
  } else {
    L.sql(`GRANT SELECT (${cols}) ON \`Implem.Pleasanter\`.\`Tenants\` TO '${name}'@'%'`);
  }
}

function roleSql(name, password, columns) {
  const cols = columns.map(L.C).join(', ');
  if (L.kind === 'pg') {
    L.sql(`DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='${name}') THEN CREATE ROLE ${name} LOGIN PASSWORD '${password}'; END IF; END $$`);
    L.sql(`GRANT CONNECT ON DATABASE "Implem.Pleasanter" TO ${name}`);
    L.sql(`GRANT USAGE ON SCHEMA "Implem.Pleasanter" TO ${name}`);
    L.sql(`GRANT SELECT (${cols}) ON ${L.T('Users')} TO ${name}`);
  } else if (L.kind === 'mssql') {
    L.sql(`IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name='${name}') CREATE LOGIN ${name} WITH PASSWORD='${password}', CHECK_POLICY=OFF`);
    L.sql(`IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name='${name}') CREATE USER ${name} FOR LOGIN ${name}`);
    L.sql(`GRANT SELECT ON ${L.T('Users')} (${cols}) TO ${name}`);
  } else {
    L.sql(`CREATE USER IF NOT EXISTS '${name}'@'%' IDENTIFIED BY '${password}'`);
    L.sql(`GRANT SELECT (${cols}) ON \`Implem.Pleasanter\`.\`Users\` TO '${name}'@'%'`);
  }
}

function connString(role, password) {
  const db = `vv216-${L.kind}-db`;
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
  run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', path.join(dir, 'k.pem'), '-out', path.join(dir, 'c.pem'), '-days', '2', '-subj', '/CN=vv216 oauth');
  run('pkcs12', '-export', '-inkey', path.join(dir, 'k.pem'), '-in', path.join(dir, 'c.pem'), '-out', path.join(dir, 'c.pfx'), '-passout', 'pass:');
  certB64 = fs.readFileSync(path.join(dir, 'c.pfx')).toString('base64');
  return certB64;
}

function startWrapper(general, { separatePasswordRole = true, logLevel = 'Information', totpRole = false, readerRole = ['vv216_reader', S.ROLE_READER_PW], extraEnv = {}, netContainer } = {}) {
  const dir = path.join(W, 'wrapper');
  fs.rmSync(path.join(dir, 'App_Data', 'Wrapper'), { recursive: true, force: true });
  fs.mkdirSync(path.join(dir, 'App_Data', 'Parameters'), { recursive: true });
  const g = {
    Enabled: true, Issuer: ISSUER, PleasanterUrl: `http://vv216-${L.kind}-app:8080/`, TenantId: 1, AllowDevelopmentHttp: true,
    SigningCertificateBase64: certificate(), EncryptionCertificateBase64: certificate(),
    Clients: [{ ClientId: 'vv216', DisplayName: 'vv216 test', RedirectUris: [CALLBACK] }],
    PleasanterSession: { AllowInternalHttp: true }, LoginModes: ['Password'], ...general
  };
  fs.writeFileSync(path.join(dir, 'App_Data', 'Parameters', 'General.json'), JSON.stringify(g));
  const rds = { Dbms: { pg: 'PostgreSQL', mssql: 'SQLServer', mysql: 'MySQL' }[L.kind], Provider: 'Local', UserConnectionString: connString(...readerRole), SqlCommandTimeOut: 30 };
  if (separatePasswordRole) { rds.PasswordConnectionString = connString('vv216_pw', S.ROLE_PW_PW); }
  if (totpRole) { rds.TotpConnectionString = connString('vv216_totp', S.ROLE_TOTP_PW); }
  fs.writeFileSync(path.join(dir, 'App_Data', 'Parameters', 'Rds.json'), JSON.stringify(rds));
  try { docker('rm', '-f', 'vv216-wrapper'); } catch { /* なし */ }
  const args = ['run', '-d', '--name', 'vv216-wrapper', '--network', 'vv216-net', '-p', `127.0.0.1:${PORT}:8080`, '-v', `${dir}:/app`, '-v', `${path.join(W, 'ldap-certs')}:/certs:ro`, '-w', '/app', ...(process.env.E2E_WRAPPER_USER ? ['--user', process.env.E2E_WRAPPER_USER, '-e', 'HOME=/tmp'] : []),
    '-e', 'ASPNETCORE_ENVIRONMENT=Development', '-e', 'ASPNETCORE_URLS=http://0.0.0.0:8080', '-e', 'DOTNET_CLI_TELEMETRY_OPTOUT=1',
    '-e', `Logging__LogLevel__Default=${logLevel}`, '-e', `Logging__LogLevel__Microsoft.AspNetCore=${logLevel}`, 'mcr.microsoft.com/dotnet/sdk:10.0', 'dotnet', 'VehicleVision.PleasanterTools.McpOAuthWrapper.dll'];
  // 追加の環境変数は、値を引数へ出さず、クライアントの環境（-e 名前）で渡す。
  const extraNames = Object.keys(extraEnv).flatMap(k => ['-e', k]);
  args.splice(args.indexOf('mcr.microsoft.com/dotnet/sdk:10.0'), 0, ...extraNames);
  // IdP の試験は、IdP のコンテナのネットワークの名前空間を共有する（ポートの公開は IdP のコンテナ側）。
  if (netContainer) { args.splice(args.indexOf('--network'), 4, '--network', `container:${netContainer}`); }
  execFileSync('docker', args, { encoding: 'utf8', env: { ...ENV, ...extraEnv }, stdio: ['ignore', 'pipe', 'pipe'] });
}
async function waitWrapper() {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(ISSUER + 'health/live'); if (r.ok) { return; } } catch { /* 待つ */ }
    await new Promise(r => setTimeout(r, 1000));
  }
  throw new Error('wrapper did not start: ' + wrapperLogsAll().slice(-2000));
}
const wrapperLogs = () => { try { const r = execFileSync('docker', ['logs', 'vv216-wrapper'], { encoding: 'utf8', env: ENV, stdio: ['ignore', 'pipe', 'pipe'] }); return r; } catch (e) { return String(e.stdout || '') + String(e.stderr || ''); } };
const wrapperLogsAll = () => { const r = require('child_process').spawnSync('docker', ['logs', 'vv216-wrapper'], { encoding: 'utf8', env: ENV, maxBuffer: 1 << 29 }); return (r.stdout || '') + (r.stderr || ''); };

// ---- OAuth クライアント（ブラウザーの代わりに Cookie の入れ物だけを持つ）----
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
    // ラッパーの OAuth の入口には、接続元ごとに 1 分 30 回の制限がある。試験の連続送信では、待ってやり直す。
    for (let i = 0; i < 12; i++) {
      const res = await this.once(url, init);
      if (res.status !== 429) { return res; }
      await new Promise(r => setTimeout(r, 10000));
    }
    throw new Error('429 が続きました');
  }
  async once(url, init) {
    const res = await fetch(url.startsWith('http') ? url : ISSUER.replace(/\/$/, '') + url, { redirect: 'manual', ...init, headers: { cookie: this.header(), ...(init.headers || {}) } });
    this.store(res);
    return res;
  }
  async post(url, form) { return this.req(url, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(form).toString() }); }
}
const decode = s => s.replace(/&#x([0-9A-F]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16))).replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(+d)).replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>');
const hidden = (html, name) => decode((html.match(new RegExp(`name="${name}"[^>]*value="([^"]*)"`)) || [])[1] || '');
const alertText = html => { const m = html.match(/role="alert">([\s\S]*?)<\/div>/); return m ? decode(m[1]).trim() : ''; };
const verifier = 'v'.repeat(43);
const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
const authorizeUrl = () => `${ISSUER}connect/authorize?` + new URLSearchParams({ client_id: 'vv216', response_type: 'code', redirect_uri: CALLBACK, scope: 'mcp offline_access', state: 'st', code_challenge: challenge, code_challenge_method: 'S256', resource: ISSUER + 'mcp' });

// パスワードのログインを送る。戻り値: { html, consent（同意画面なら true）, alert }
async function passwordLogin(b, loginId, password, { page } = {}) {
  const res = await b.req(authorizeUrl());
  const html = page ?? await res.text();
  const action = decode((html.match(/<form[^>]*action="([^"]*account\/password[^"]*)"/) || [])[1] || '');
  const form = { __RequestVerificationToken: hidden(html, '__RequestVerificationToken'), requestTicket: hidden(html, 'requestTicket'), decision: 'login', loginId };
  if (password !== undefined) { form.password = password; }
  const post = await b.post(action, form);
  const body = await post.text();
  if (process.env.DEBUG) { console.log('DEBUG', post.status, action, body.slice(0, 1500)); }
  return { status: post.status, html: body, consent: /name="ticket"/.test(body), alert: alertText(body) };
}
// 同意からトークン・MCP まで。成功なら { token, mcp, tools }。
async function approveAndUse(b, r) {
  const action = decode((r.html.match(/<form[^>]*action="([^"]*account\/consent[^"]*)"/) || [])[1] || '');
  const post = await b.post(action, { __RequestVerificationToken: hidden(r.html, '__RequestVerificationToken'), requestTicket: hidden(r.html, 'requestTicket'), ticket: hidden(r.html, 'ticket'), decision: 'approve' });
  const step = await b.req(post.headers.get('location'));
  const code = new URL(step.headers.get('location')).searchParams.get('code');
  const tokenRes = await fetch(ISSUER + 'connect/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'authorization_code', client_id: 'vv216', code, redirect_uri: CALLBACK, code_verifier: verifier, resource: ISSUER + 'mcp' }).toString() });
  const tokenText = await tokenRes.text();
  const access = JSON.parse(tokenText).access_token;
  const headers = { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: 'Bearer ' + access };
  const init = await fetch(ISSUER + 'mcp', { method: 'POST', headers, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'vv216', version: '1' } } }) });
  const session = init.headers.get('mcp-session-id');
  await init.text();
  const list = await fetch(ISSUER + 'mcp', { method: 'POST', headers: { ...headers, 'mcp-session-id': session }, body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }) });
  const text = await list.text();
  const tools = (text.match(/"name"\s*:/g) || []).length;
  return { tokenText, mcp: init.status, tools, code, access };
}
const ok = async (loginId, password) => { const b = new Browser(); return passwordLogin(b, loginId, password).then(r => ({ r, b })); };

function sqlSnapshot(loginId) {
  return L.sql(`SELECT ${['Password', 'Lockout', 'LockoutCounter', 'LastLoginTime', 'UpdatedTime', 'Ver'].map(L.C).join(', ')} FROM ${L.T('Users')} WHERE ${L.C('LoginId')} = '${loginId}'`);
}

async function local() {
  startWrapper({ PasswordLogin: { Provider: 'Local', MaxAttemptsPerIp: 500, MaxAttemptsPerLoginId: 500, MaxAttemptsPerLoginIdAndIp: 100 } }, { logLevel: 'Trace' });
  await waitWrapper();
  const FAIL = 'ログインできません。ID とパスワードを確認し、時間を置いて再試行してください。';
  const before = sqlSnapshot('vvlocal1');
  const { r, b } = await ok('vvlocal1', S.LOCAL_PW);
  check('本体が作ったユーザーのパスワードで同意画面へ進む（ハッシュ方式の一致）', r.consent, r.alert);
  const used = await approveAndUse(b, r);
  check('トークンを取得でき、MCP の initialize が 200 で tools/list が 20 件', used.mcp === 200 && used.tools === 20, `mcp=${used.mcp} tools=${used.tools}`);
  const upper = await ok('VVLOCAL1', S.LOCAL_PW);
  check('ID の大文字小文字を区別しない', upper.r.consent);
  const wrong = (await ok('vvlocal1', S.LOCAL_PW + 'x')).r, ghost = (await ok('nobody-here', S.LOCAL_PW)).r;
  check('誤パスワード・存在しない ID は同じメッセージ', wrong.alert === FAIL && ghost.alert === FAIL && !wrong.consent && !ghost.consent, wrong.alert === ghost.alert ? '' : 'differ');
  check('空のパスワード・パスワード未送信は拒否', !(await ok('vvlocal1', '')).r.consent && !(await ok('vvlocal1', undefined)).r.consent);
  check('許可文字外（* ( ) 空白）の ID は拒否', (await Promise.all(['vvlocal*', 'a)(b', 'a b'].map(i => ok(i, S.LOCAL_PW)))).every(x => !x.r.consent));
  for (const id of ['vvlocal2', 'vvlocal3', 'vvlocal4', 'vvlocal7']) {
    const x = (await ok(id, S.LOCAL_PW)).r;
    check(`${{ vvlocal2: '無効', vvlocal3: 'ロック', vvlocal4: '利用期限切れ', vvlocal7: 'API 禁止' }[id]}は正パスワードでも同じメッセージで拒否`, !x.consent && x.alert === FAIL, x.alert.slice(0, 40));
  }
  const empty = (await ok('vvlocal6', S.LOCAL_PW)).r;
  check('Password が空の行は照合の対象にしない', !empty.consent && empty.alert === FAIL, empty.alert.slice(0, 40) + ' ' + empty.status);
  const expired = (await ok('vvlocal8', S.LOCAL_PW)).r;
  check('パスワード期限切れは認証後に変更の案内（同意へ進まない）', !expired.consent && /パスワードの有効期限が切れています/.test(expired.alert), expired.alert.slice(0, 30));
  check('期限切れの利用者でも誤パスワードでは案内しない', (await ok('vvlocal8', 'x')).r.alert === FAIL);
  const nokey = (await ok('vvlocal5', S.LOCAL_PW)).r;
  check('API キーが未発行の利用者は案内（同意へ進まない）', !nokey.consent && /API キーが未発行/.test(nokey.alert), nokey.alert.slice(0, 30));
  // 本体の失敗回数・最終ログインを更新しない（読み取り専用）
  const after = sqlSnapshot('vvlocal1');
  check('Users の Password・Lockout・LockoutCounter・LastLoginTime・UpdatedTime・Ver が変わらない', before === after, before === after ? '' : 'changed');
  // 秘密がどこにも残らない
  const logs = wrapperLogsAll();
  const hash = crypto.createHash('sha512').update(S.LOCAL_PW).digest('hex');
  const leaks = [S.LOCAL_PW, S.LOCAL_PW + 'x', hash, 'vvlocal1', 'VVLOCAL1', 'nobody-here'].filter(x => logs.includes(x));
  check('ラッパーのログ（Trace）にパスワード・ハッシュ・ID が出ない', leaks.length === 0, leaks.map(x => x.slice(0, 4) + '…').join(','));
  check('ログに成功と失敗の分類（UserId・経路）は残る', /パスワードログインを確認しました（UserId \d+、経路 Local）/.test(logs) && /パスワードログインに失敗しました/.test(logs));
  check('トークンの応答にパスワード・ハッシュ・API キーが無い', !used.tokenText.includes(S.LOCAL_PW) && !used.tokenText.includes(hash) && !/[0-9a-f]{128}/.test(used.tokenText));
  const stateDir = path.join(W, 'wrapper', 'App_Data', 'Wrapper');
  const files = [];
  const walk = d => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); e.isDirectory() ? walk(p) : files.push(p); } };
  walk(stateDir);
  const apiKey = L.sql(`SELECT ${L.C('ApiKey')} FROM ${L.T('Users')} WHERE ${L.C('LoginId')} = 'vvlocal1'`);
  const stateLeaks = files.filter(f => { const c = fs.readFileSync(f).toString('latin1'); return c.includes(S.LOCAL_PW) || c.includes(hash) || c.includes(apiKey); });
  check('OAuth の状態（SQLite・鍵）にパスワード・ハッシュ・API キーが残らない', stateLeaks.length === 0, `${files.length} ファイル`);
  // OAuth のエンドポイントへ送られたパスワードの拒否
  const bad = await fetch(ISSUER + 'connect/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'password', client_id: 'vv216', username: 'vvlocal1', password: S.LOCAL_PW }).toString() });
  check('/connect/token へ送られたパスワードは 400 で拒否', bad.status === 400 && !(await bad.text()).includes(S.LOCAL_PW));
  check('/connect/authorize のクエリのパスワードは 400 で拒否', (await fetch(authorizeUrl() + '&password=x')).status === 400);
  // 最小権限の確認
  if (L.kind === 'pg') {
    const denied = (() => { try { execFileSync('docker', ['exec', '-e', 'PGPASSWORD=' + S.ROLE_READER_PW, 'vv216-pg-db', 'psql', '-h', 'localhost', '-U', 'vv216_reader', '-d', 'Implem.Pleasanter', '-At', '-c', 'SELECT "Password" FROM "Implem.Pleasanter"."Users" LIMIT 1'], { env: ENV, stdio: 'pipe' }); return false; } catch { return true; } })();
    check('通常の読み取りロールは Password 列を読めない（分離した資格情報だけが読める）', denied);
  }
}

async function limit() {
  startWrapper({ PasswordLogin: { Provider: 'Local', MaxAttemptsPerIp: 12, MaxAttemptsPerLoginId: 8, MaxAttemptsPerLoginIdAndIp: 3 } });
  await waitWrapper();
  const LIMIT = '試行回数が上限';
  for (let i = 0; i < 3; i++) { await ok('vvlocal9', 'bad' + i); }
  const blocked = (await ok('vvlocal9', S.LOCAL_PW)).r;
  check('同じ ID・同じ接続元の 3 回の失敗の後は、正パスワードでも拒否', !blocked.consent && blocked.alert.includes(LIMIT), blocked.alert.slice(0, 20));
  check('別の ID は影響を受けない', (await ok('vvlocal1', S.LOCAL_PW)).r.consent);
  for (let i = 0; i < 3; i++) { await ok('ghost-user', 'bad'); }
  check('存在しない ID も同じ上限で数える（ID の存在を区別させない）', (await ok('ghost-user', 'bad')).r.alert.includes(LIMIT));
  // 接続元ごとの上限（12）。上限で拒否した試行と、成功した試行は数えない（#420）ので、ここまでで 3+3=6 回
  for (let i = 0; i < 6; i++) { await ok('spray' + i, 'bad'); }
  check('接続元ごとの上限は ID を変えても超えられない', (await ok('vvlocal2', S.LOCAL_PW)).r.alert.includes(LIMIT));
  const logs = wrapperLogsAll();
  check('上限の発動がログに残り、パスワード・ID は含まない', logs.includes('試行回数が上限に達しました') && !logs.includes(S.LOCAL_PW) && !logs.includes('ghost-user'));
}

async function ldap() {
  const ls = ldapSecrets();
  const base = 'dc=example,dc=test';
  const ldapGeneral = (provider, root, extra = {}) => ({
    PasswordLogin: {
      Provider: provider, MaxAttemptsPerIp: 500, MaxAttemptsPerLoginId: 500, MaxAttemptsPerLoginIdAndIp: 100,
      Ldap: { LdapSearchRoot: root, LdapSearchProperty: 'uid', LdapSyncUser: `cn=search,${base}`, LdapSyncPassword: ls.LDAP_SEARCH_PASSWORD, CaCertificatePath: '/certs/ca.crt', TimeoutSeconds: 10,
        LdapLoginPattern: '{loginId}@example.test', LdapAuthenticationType: 'Secure', NetBiosDomainName: 'EXAMPLE', ...extra }
    }
  });
  const FAIL = 'ログインできません。ID とパスワードを確認し、時間を置いて再試行してください。';
  const attempt = async (id, pw) => (await ok(id, pw)).r;

  // 1. LDAP のみ（LDAPS）
  startWrapper(ldapGeneral('LDAP', `ldaps://vv216-ldap:636/${base}`), { logLevel: 'Trace' });
  await waitWrapper();
  let r = await ok('ldapuser1', ls.LDAP_USER_PASSWORD);
  check('[LDAP/LDAPS] 正しい LDAP パスワードで同意へ進む（Users の行あり・Password は空）', r.r.consent, r.r.alert);
  const used = await approveAndUse(r.b, r.r);
  check('[LDAP/LDAPS] トークンと MCP（tools/list 20 件）', used.mcp === 200 && used.tools === 20);
  check('[LDAP] 誤パスワード・存在しない ID・空パスワードは同じメッセージ',
    (await attempt('ldapuser1', ls.LDAP_USER_PASSWORD + 'x')).alert === FAIL && (await attempt('nobody', ls.LDAP_USER_PASSWORD)).alert === FAIL && !(await attempt('ldapuser1', '')).consent);
  const ghost = await attempt('ldapuser2', ls.LDAP_USER2_PASSWORD);
  check('[LDAP] LDAP が通っても Users に行がない利用者は拒否（同じメッセージ。ラッパーは Users を作らない）', !ghost.consent && ghost.alert === FAIL);
  check('[LDAP] Users に行は作られていない', L.sql(`SELECT COUNT(*) FROM ${L.T('Users')} WHERE ${L.C('LoginId')} = 'ldapuser2'`) === '0');
  const inj = await Promise.all(['ldapuser*', 'ldapuser1)(uid=*', '*'].map(i => attempt(i, ls.LDAP_USER_PASSWORD)));
  check('[LDAP] フィルターの特殊文字を含む ID は拒否（入口の許可文字とエスケープ）', inj.every(x => !x.consent));
  check('[LDAP] LDAP のみのとき、ローカルのパスワードは使われない', !(await attempt('ldapuser22', S.LDAPLOCAL_PW)).consent && (await attempt('ldapuser22', ls.LDAP_USER2_PASSWORD)).consent);
  check('[LDAP] バックスラッシュを含む ID（エスケープ対象）が通る', (await attempt('dom\\ldapuser3', ls.LDAP_USER3_PASSWORD)).consent);
  L.sql(`UPDATE ${L.T('Users')} SET ${L.C('Disabled')} = ${L.BOOL(true)} WHERE ${L.C('LoginId')} = 'ldapuser22'`);
  const dis = await attempt('ldapuser22', ls.LDAP_USER2_PASSWORD);
  check('[LDAP] LDAP が通っても Users が無効なら拒否（本体は LDAP 成功でも無効なら使えない）', !dis.consent && dis.alert === FAIL);
  L.sql(`UPDATE ${L.T('Users')} SET ${L.C('Disabled')} = ${L.BOOL(false)} WHERE ${L.C('LoginId')} = 'ldapuser22'`);
  let logs = wrapperLogsAll();
  const secrets = [ls.LDAP_USER_PASSWORD, ls.LDAP_USER2_PASSWORD, ls.LDAP_USER3_PASSWORD, ls.LDAP_SEARCH_PASSWORD, S.LDAPLOCAL_PW];
  check('[LDAP] ログ（Trace）に LDAP・ローカルのパスワード・検索用アカウントのパスワードが出ない', !secrets.some(x => logs.includes(x)));
  check('[LDAP] ログに ID（ldapuser1 など）が出ない', !['ldapuser1', 'ldapuser2', 'ldapuser22', 'nobody'].some(x => logs.includes(x)));
  check('[LDAP] ADSI だけの項目を設定したときは起動時の警告（使われない）', /LdapLoginPattern/.test(logs) && /LdapAuthenticationType/.test(logs) && /NetBiosDomainName/.test(logs));
  const stateDir = path.join(W, 'wrapper', 'App_Data', 'Wrapper'); const files = [];
  const walk = d => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); e.isDirectory() ? walk(p) : files.push(p); } };
  walk(stateDir);
  check('[LDAP] OAuth の状態に LDAP のパスワードが残らない', !files.some(f => secrets.some(x => fs.readFileSync(f).toString('latin1').includes(x))));

  // 2. LDAP 停止中（LDAP のみ）
  docker('stop', 'vv216-ldap');
  const down = await attempt('ldapuser1', ls.LDAP_USER_PASSWORD);
  check('[LDAP] LDAP の停止中は、同じメッセージで拒否', !down.consent && down.alert === FAIL);
  check('[LDAP] 停止がログに接続エラーとして区別して残る', /LDAP を検証できませんでした/.test(wrapperLogsAll()));
  docker('start', 'vv216-ldap');
  await new Promise(res => setTimeout(res, 8000));

  // 3. LDAP+Local
  startWrapper(ldapGeneral('LDAP+Local', `ldaps://vv216-ldap:636/${base}`));
  await waitWrapper();
  check('[LDAP+Local] LDAP のパスワードで入れる', (await attempt('ldapuser22', ls.LDAP_USER2_PASSWORD)).consent);
  check('[LDAP+Local] LDAP が失敗しても、ローカルのパスワードが正しければ入れる（本体に合わせる）', (await attempt('ldapuser22', S.LDAPLOCAL_PW)).consent);
  check('[LDAP+Local] どちらでもないパスワードは拒否', !(await attempt('ldapuser22', 'wrong-pw')).consent);
  check('[LDAP+Local] LDAP にいないローカルの利用者（vvlocal1）はローカルで入れる', (await attempt('vvlocal1', S.LOCAL_PW)).consent);
  check('[LDAP+Local] LDAP が作る行（Password が空）は LDAP の誤パスワードで入れない', !(await attempt('ldapuser1', S.LOCAL_PW)).consent);
  docker('stop', 'vv216-ldap');
  check('[LDAP+Local] LDAP の停止中も、ローカルの利用者は入れる', (await attempt('ldapuser22', S.LDAPLOCAL_PW)).consent && (await attempt('vvlocal1', S.LOCAL_PW)).consent);
  check('[LDAP+Local] LDAP の停止中、LDAP だけの利用者（Password が空）は入れない', !(await attempt('ldapuser1', ls.LDAP_USER_PASSWORD)).consent && !(await attempt('ldapuser1', '')).consent);
  docker('start', 'vv216-ldap');
  await new Promise(res => setTimeout(res, 8000));

  // 4. StartTLS
  startWrapper(ldapGeneral('LDAP', `ldap://vv216-ldap:389/${base}`));
  await waitWrapper();
  check('[StartTLS] ldap:// でも StartTLS を張って認証できる', (await attempt('ldapuser1', ls.LDAP_USER_PASSWORD)).consent);
  check('[StartTLS] 誤パスワードは拒否', !(await attempt('ldapuser1', 'wrong-pw')).consent);

  // 5. 証明書の検証
  const rejects = async (label, general, stage = '(接続|StartTLS)') => {
    startWrapper(general); await waitWrapper();
    const x = await attempt('ldapuser1', ls.LDAP_USER_PASSWORD);
    const logText = wrapperLogsAll();
    check(label, !x.consent && x.alert === FAIL && new RegExp('LDAP を検証できませんでした（段階 ' + stage).test(logText), (logText.match(/段階 [^、]+、[^）]+/) || [''])[0]);
  };
  await rejects('[TLS] ホスト名が証明書と一致しない（別名 vv216-ldap-alt、LDAPS）は拒否', ldapGeneral('LDAP', `ldaps://vv216-ldap-alt:636/${base}`));
  await rejects('[TLS] ホスト名が証明書と一致しない（StartTLS）は拒否', ldapGeneral('LDAP', `ldap://vv216-ldap-alt:389/${base}`));
  await rejects('[TLS] 信頼されない CA（LDAPS）は拒否', ldapGeneral('LDAP', `ldaps://vv216-ldap:636/${base}`, { CaCertificatePath: '/certs/other-ca.crt' }));
  await rejects('[TLS] 信頼されない CA（StartTLS）は拒否', ldapGeneral('LDAP', `ldap://vv216-ldap:389/${base}`, { CaCertificatePath: '' }));
  await rejects('[TLS] CA を指定せずシステムの信頼に無い証明書（LDAPS）は拒否', ldapGeneral('LDAP', `ldaps://vv216-ldap:636/${base}`, { CaCertificatePath: '' }));
  // 6. 検索用アカウントの誤り
  await rejects('[LDAP] 検索用アカウントのパスワード誤りは、検証できない扱いで拒否', ldapGeneral('LDAP', `ldaps://vv216-ldap:636/${base}`, { LdapSyncPassword: 'wrong-sync-pw' }), '検索用アカウントのバインド');
  // 7. 設定の誤り（起動時に拒否）
  startWrapper({ PasswordLogin: { Provider: 'LDAP', Ldap: { LdapSearchRoot: 'http://x/dc=y' } } });
  await new Promise(res => setTimeout(res, 6000));
  check('[設定] LdapSearchRoot が ldap(s):// でなければ起動を拒否', /LdapSearchRoot/.test(wrapperLogsAll()) && !(await fetch(ISSUER + 'health/live').then(r => r.ok, () => false)));
}

// API キーモードのログインで、Trace ログにも API キーが残らないことの確認（#238）。
async function apikey() {
  startWrapper({ LoginModes: ['ApiKey'] }, { logLevel: 'Trace', separatePasswordRole: false });
  await waitWrapper();
  const key = L.sql(`SELECT ${L.C('ApiKey')} FROM ${L.T('Users')} WHERE ${L.C('LoginId')} = 'vvlocal1'`);
  const wrong = 'f'.repeat(128);
  const login = async (b, apiKey) => {
    const res = await b.req(authorizeUrl());
    const html = await res.text();
    const action = decode((html.match(/<form[^>]*action="([^"]*account\/login[^"]*)"/) || [])[1] || '');
    const post = await b.post(action, { __RequestVerificationToken: hidden(html, '__RequestVerificationToken'), requestTicket: hidden(html, 'requestTicket'), decision: 'login', apiKey });
    const body = await post.text();
    return { status: post.status, html: body, consent: /name="ticket"/.test(body), alert: alertText(body) };
  };
  const b = new Browser();
  const bad = await login(b, wrong);
  check('存在しない API キーは拒否される', !bad.consent && bad.alert.length > 0, bad.alert.slice(0, 30));
  const r = await login(b, key);
  check('正しい API キーで同意画面へ進む（挙動は変わらない）', r.consent, r.alert);
  const used = await approveAndUse(b, r);
  check('トークンを取得でき、MCP の initialize が 200 で tools/list が 20 件', used.mcp === 200 && used.tools === 20, `mcp=${used.mcp} tools=${used.tools}`);
  const logs = wrapperLogsAll();
  check('Trace のログが取れている（MVC の実行ログがある）', /Executing action method/.test(logs) && logs.length > 5000, `${logs.length} 文字`);
  check('ラッパーのログ（Trace）に API キー（成功・失敗のどちらも）が 0 件', !logs.includes(key) && !logs.includes(wrong) && !/[0-9a-f]{128}/.test(logs), `${logs.split(key).length - 1} 件`);
  check('トークンの応答に API キーが無い', !used.tokenText.includes(key) && !/[0-9a-f]{128}/.test(used.tokenText));
  const refresh = JSON.parse(used.tokenText).refresh_token;
  const protocolLeaks = [['認可コード', used.code], ['アクセストークン', used.access], ['リフレッシュトークン', refresh]].filter(([, v]) => logs.includes(v)).map(([n]) => n);
  check('ラッパーのログ（Trace）に認可コード・アクセストークン・リフレッシュトークンが 0 件', protocolLeaks.length === 0, protocolLeaks.join(','));
  const ticketHits = (logs.match(/CfDJ8[A-Za-z0-9_-]{40,}/g) || []).length;
  console.log('INFO 保護済みチケット（requestTicket・ticket。Data Protection の暗号文）のログ出現:', ticketHits);
  const files = [];
  const walk = d => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const q = path.join(d, e.name); e.isDirectory() ? walk(q) : files.push(q); } };
  walk(path.join(W, 'wrapper', 'App_Data', 'Wrapper'));
  const stateLeaks = files.filter(f => { const c = fs.readFileSync(f).toString('latin1'); return c.includes(key) || c.includes(wrong); });
  check('OAuth の状態（SQLite・鍵）に API キーが 0 件', stateLeaks.length === 0, `${files.length} ファイル`);
}

// RFC 6238（HMAC-SHA1・6 桁・30 秒）の試験側の実装。本体と同じ種（Base32）から、指定した時刻の窓のコードを作る。
function totpCode(seed, atMs) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of seed) { bits += alphabet.indexOf(ch).toString(2).padStart(5, '0'); }
  const key = Buffer.from(bits.match(/.{8}/g).map(x => parseInt(x, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(atMs / 30000)));
  const mac = crypto.createHmac('sha1', key).update(counter).digest();
  const o = mac[19] & 0xf;
  const n = ((mac[o] & 0x7f) << 24) | (mac[o + 1] << 16) | (mac[o + 2] << 8) | mac[o + 3];
  return String(n % 1000000).padStart(6, '0');
}
const currentCode = seed => totpCode(seed, Date.now());
// 許容幅（前後 1 窓）に入らない 6 桁
const wrongCode = seed => { for (let i = 0; ; i++) { const c = String(100000 + i * 7919 % 900000); if (![-1, 0, 1].some(d => totpCode(seed, Date.now() + d * 30000) === c)) { return c; } } };
async function submitCode(b, r, code) {
  const action = decode((r.html.match(/<form[^>]*action="([^"]*account\/totp[^"]*)"/) || [])[1] || '');
  const post = await b.post(action, { __RequestVerificationToken: hidden(r.html, '__RequestVerificationToken'), requestTicket: hidden(r.html, 'requestTicket'), challenge: hidden(r.html, 'challenge'), decision: 'verify', code });
  const body = await post.text();
  return { status: post.status, html: body, consent: /name="ticket"/.test(body), prompt: /name="challenge"/.test(body), alert: alertText(body) };
}
const asksCode = r => /name="challenge"/.test(r.html) && !r.consent;

// PasswordLogin:Totp の Enabled・AllowUnregistered（#239）。登録済み（EnableSecretKey が true で SecretKey がある）の利用者は vvtotp1、
// 未登録は vvlocal1（種なし）と vvtotp2（種はあるが EnableSecretKey が false）。登録状況は TotpConnectionString の専用ロールで読む。
async function totp() {
  const seed = S.TOTP_SEED;
  const t = L.T('Users');
  L.sql(`UPDATE ${t} SET ${L.C('SecretKey')} = '${seed}', ${L.C('EnableSecretKey')} = ${L.BOOL(true)} WHERE ${L.C('LoginId')} = 'vvtotp1'`);
  L.sql(`UPDATE ${t} SET ${L.C('SecretKey')} = '${seed}', ${L.C('EnableSecretKey')} = ${L.BOOL(false)} WHERE ${L.C('LoginId')} = 'vvtotp2'`);
  const base = { Provider: 'Local', MaxAttemptsPerIp: 500, MaxAttemptsPerLoginId: 500, MaxAttemptsPerLoginIdAndIp: 100 };
  const NOT_REGISTERED = /認証アプリが登録されていません/, FAILED_CODE = /コードが正しくありません/, UNAVAILABLE = /現在コードを確認できません/;

  // 既定（Totp の設定なし）: 2 段階目は現れない。
  startWrapper({ PasswordLogin: base }, { logLevel: 'Trace', totpRole: true });
  await waitWrapper();
  const off = await ok('vvtotp1', S.LOCAL_PW);
  check('[既定] Totp を設定しないと、登録済みの利用者でもコードを求められず、同意の画面へ進む（現状と同じ）', off.r.consent && !asksCode(off.r), off.r.alert);
  const probe = new Browser();
  const page = await (await probe.req(authorizeUrl())).text();
  const direct = await probe.post('/account/totp', { __RequestVerificationToken: hidden(page, '__RequestVerificationToken'), requestTicket: hidden(page, 'requestTicket'), challenge: 'x', decision: 'verify', code: '000000' });
  check('[既定] 2 段階目の受け口（POST /account/totp）は 404', direct.status === 404, String(direct.status));

  // Enabled=true・AllowUnregistered=false（既定）
  startWrapper({ PasswordLogin: { ...base, Totp: { Enabled: true } } }, { logLevel: 'Trace', totpRole: true });
  await waitWrapper();
  const b1 = new Browser();
  const login1 = await passwordLogin(b1, 'vvtotp1', S.LOCAL_PW);
  check('[Enabled] 登録済みの利用者は、パスワードの確認のあと、同意ではなくコードの入力画面になる', asksCode(login1) && !login1.consent, login1.alert);
  const bad = await submitCode(b1, login1, wrongCode(seed));
  check('[Enabled] 誤ったコードは拒否され、同意に進まず入力画面に戻る', !bad.consent && FAILED_CODE.test(bad.alert), bad.alert.slice(0, 40));
  const code = currentCode(seed);
  const good = await submitCode(b1, bad.prompt ? bad : login1, code);
  check('[Enabled] 正しいコードで同意の画面へ進む', good.consent, good.alert);
  const used = await approveAndUse(b1, good);
  check('[Enabled] トークンを取得でき、MCP の initialize が 200 で tools/list が 20 件', used.mcp === 200 && used.tools === 20, `mcp=${used.mcp} tools=${used.tools}`);
  const b2 = new Browser();
  const login2 = await passwordLogin(b2, 'vvtotp1', S.LOCAL_PW);
  const replayed = await submitCode(b2, login2, code);
  check('[Enabled] 使用済みのコード（同じ時間窓）の再利用は拒否される', !replayed.consent && FAILED_CODE.test(replayed.alert), replayed.alert.slice(0, 40));
  const wrongPw = (await ok('vvtotp1', S.LOCAL_PW + 'x')).r;
  check('[Enabled] パスワードが誤りなら、コードの画面には進まない', !asksCode(wrongPw) && !wrongPw.consent && wrongPw.alert.length > 0);
  for (const id of ['vvlocal1', 'vvtotp2']) {
    const x = (await ok(id, S.LOCAL_PW)).r;
    check(`[AllowUnregistered=false] 未登録の利用者（${id === 'vvlocal1' ? '種なし' : 'EnableSecretKey が false'}）は、正しいパスワードでも同意に進めず、未登録の案内になる`, !x.consent && !asksCode(x) && NOT_REGISTERED.test(x.alert), x.alert.slice(0, 40));
  }

  // Enabled=true・AllowUnregistered=true
  startWrapper({ PasswordLogin: { ...base, Totp: { Enabled: true, AllowUnregistered: true } } }, { logLevel: 'Trace', totpRole: true });
  await waitWrapper();
  const un = await ok('vvlocal1', S.LOCAL_PW);
  check('[AllowUnregistered=true] 未登録の利用者（種なし）は、コードなしで同意の画面へ進む', un.r.consent && !asksCode(un.r), un.r.alert);
  const unUsed = await approveAndUse(un.b, un.r);
  check('[AllowUnregistered=true] 未登録の利用者もトークンを取得でき、MCP が 200（確定の段階でも拒否されない）', unUsed.mcp === 200 && unUsed.tools === 20, `mcp=${unUsed.mcp}`);
  const un2 = await ok('vvtotp2', S.LOCAL_PW);
  check('[AllowUnregistered=true] EnableSecretKey が false の利用者も未登録として、コードなしで進む', un2.r.consent && !asksCode(un2.r), un2.r.alert);
  const reg = await ok('vvtotp1', S.LOCAL_PW);
  check('[AllowUnregistered=true] 登録済みの利用者には、許可の設定でも必ずコードを求める', asksCode(reg.r) && !reg.r.consent);
  const regBad = await submitCode(reg.b, reg.r, wrongCode(seed));
  check('[AllowUnregistered=true] 登録済みの利用者は、誤ったコードでは進めない', !regBad.consent && FAILED_CODE.test(regBad.alert));
  const unLogs = wrapperLogsAll();
  check('[AllowUnregistered=true] 未登録を許して通したことがログに残る（UserId だけ。ID・種・コードは残らない）', /TOTP が未登録の利用者のため、設定により 2 段階認証なしで進めます（モード \w+、UserId \d+）/.test(unLogs));

  // 登録状況を読めない（TotpConnectionString なし。通常の読み取りロールには SecretKey の列の権限がない）: 許可の設定でも通さない。
  startWrapper({ PasswordLogin: { ...base, Totp: { Enabled: true, AllowUnregistered: true } } }, { logLevel: 'Trace' });
  await waitWrapper();
  const blind = (await ok('vvlocal1', S.LOCAL_PW)).r;
  check('[読めない] 登録状況を読めないときは、AllowUnregistered=true でも通さず、確認できない案内になる', !blind.consent && !asksCode(blind) && UNAVAILABLE.test(blind.alert), blind.alert.slice(0, 40));
  check('[読めない] ログに原因の分類（TOTP の登録状況を読めません）が残る', /TOTP の登録状況を読めません/.test(wrapperLogsAll()));

  // 秘密の混入
  const logs = [unLogs, wrapperLogsAll()];
  const hash = crypto.createHash('sha512').update(S.LOCAL_PW).digest('hex');
  const leaked = [seed, code, S.LOCAL_PW, hash, 'vvtotp1', 'vvtotp2'].filter(x => logs.some(l => l.includes(x)));
  check('ラッパーのログ（Trace）に、TOTP の種・使用したコード・パスワード・ハッシュ・ID が出ない', leaked.length === 0, leaked.map(x => x.slice(0, 3) + '…').join(','));
  const files = [];
  const walk = d => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); e.isDirectory() ? walk(p) : files.push(p); } };
  walk(path.join(W, 'wrapper', 'App_Data', 'Wrapper'));
  const stateLeaks = files.filter(f => { const c = fs.readFileSync(f).toString('latin1'); return c.includes(seed) || c.includes(code) || c.includes(S.LOCAL_PW); });
  check('OAuth の状態に、TOTP の種・使用したコード・パスワードが残らない', stateLeaks.length === 0, `${files.length} ファイル`);
  check('トークンの応答に、TOTP の種・コードが無い', !used.tokenText.includes(seed) && !used.tokenText.includes(code));
}

// 起動時の設定の検査（#352）。綴りの違う項目・型の合わない値は、起動を拒否する（黙って既定値になる事故を防ぐ）。
// 終了コードとログの分類で確かめる。ログに、設定の値そのもの（下の目印）は出さない。
async function config() {
  const MARK = 'vv-config-marker-' + crypto.randomBytes(6).toString('hex');
  const base = { Provider: 'Local' };
  const exited = async () => {
    for (let i = 0; i < 60; i++) {
      const state = docker('inspect', '-f', '{{.State.Status}} {{.State.ExitCode}}', 'vv216-wrapper').trim().split(' ');
      if (state[0] === 'exited') { return Number(state[1]); }
      await new Promise(r => setTimeout(r, 1000));
    }
    return null;
  };
  // 型の変換（設定のバインダー）が検査より先に失敗する項目も、項目名だけを示し、値は出さない（#382。BridgeOptionsLoader）。
  // binderRejects は、過去に値が出ていた経緯の名残で、今は使わない（引数は残す）。
  const rejected = async (label, general, pattern, binderRejects = false) => {
    startWrapper(general);
    const code = await exited();
    const logs = wrapperLogsAll();
    check(`[起動] ${label}は、起動を拒否する（終了コードが 0 以外）`, code !== null && code !== 0, `exit ${code}`);
    if (binderRejects) {
      check(`[起動] ${label}: ログに失敗の原因（型の変換の失敗）と項目名が残る`, pattern.test(logs));
    } else {
      check(`[起動] ${label}: ログに分類（項目名）が残り、設定の値は出ない`, pattern.test(logs) && !logs.includes(MARK));
    }
    check(`[起動] ${label}: 受け付けない（health/live に応答しない）`, !(await fetch(ISSUER + 'health/live').then(r => r.ok, () => false)));
  };
  await rejected('最上位の綴りの違うキー（LoginModez）', { LoginModez: MARK }, /LoginModez は未知の項目/);
  await rejected('PasswordLogin の綴りの違うキー（MaxAttemptsPerIpp）', { PasswordLogin: { ...base, MaxAttemptsPerIpp: MARK } }, /MaxAttemptsPerIpp は未知の項目/);
  await rejected('PasswordLogin:Totp の綴りの違うキー（Enabeld）', { PasswordLogin: { ...base, Totp: { Enabeld: true } } }, /Enabeld は未知の項目/);
  await rejected('PasswordLogin:Totp:Enabled の型違い', { PasswordLogin: { ...base, Totp: { Enabled: MARK } } }, /PasswordLogin:Totp:Enabled の値の型が合いません/);
  await rejected('AllowUnregistered だけを true にした（Enabled なし）', { PasswordLogin: { ...base, Totp: { AllowUnregistered: true } } }, /AllowUnregistered を true にするときは/);
  // 正しい設定なら起動する。
  startWrapper({ PasswordLogin: { ...base, Totp: { Enabled: true, AllowUnregistered: false } } }, { totpRole: true });
  await waitWrapper();
  const logs = wrapperLogsAll();
  check('[起動] 正しい設定なら起動し、設定の検査のエラーを出さない', !/は未知の項目|が不正です/.test(logs) && (await fetch(ISSUER + 'health/live')).ok);
}

// ログイン中の API キーの自動発行（#388、#396）。Password モード（Provider=Local）で、Pleasanter 本体（実機）が受け付けるキーを発行できること。
async function autoissue() {
  const anyKey = /[0-9a-f]{128}/;
  const userId = loginId => Number(L.sql(`SELECT ${L.C('UserId')} FROM ${L.T('Users')} WHERE ${L.C('LoginId')} = '${loginId}'`));
  const keyOf = loginId => L.sql(`SELECT COALESCE(${L.C('ApiKey')}, '') FROM ${L.T('Users')} WHERE ${L.C('LoginId')} = '${loginId}'`);
  const apiStatus = async key => (await L.apiPost('/api/users/get', { ApiKey: key, View: { ColumnFilterHash: { UserId: '["Own"]' } } })).json?.StatusCode;
  const evidenceDir = path.join(W, 'wrapper', 'App_Data', 'evidence');
  fs.rmSync(evidenceDir, { recursive: true, force: true });
  fs.mkdirSync(evidenceDir, { recursive: true });
  const [id1, id2, id3] = ['vvauto1', 'vvauto2', 'vvauto3'].map(userId);
  startWrapper({
    PasswordLogin: { Provider: 'Local', MaxAttemptsPerIp: 500, MaxAttemptsPerLoginId: 500, MaxAttemptsPerLoginIdAndIp: 100 },
    ConnectionAccess: { Deny: { UserIds: [id2] } },
    AutoIssueApiKey: { Enabled: true, EvidenceLogPath: '/app/App_Data/evidence/auto.jsonl' }
  }, {
    logLevel: 'Trace', readerRole: ['vv216_autoread', S.ROLE_AUTOREAD_PW],
    extraEnv: { MCP_GENERAL_AutoIssueApiKey__ConnectionString: connString('vv216_issuer', S.ROLE_ISSUER_PW), MCP_GENERAL_AutoIssueApiKey__HmacSecretHex: S.AUTO_HMAC_HEX }
  });
  await waitWrapper();
  const keep = keyOf('vvlocal1');
  check('[前提] 試験用の利用者 3 名は、キーが未発行', ['vvauto1', 'vvauto2', 'vvauto3'].every(i => keyOf(i) === ''));
  check('[前提] vvlocal1 は、キーが発行済み', /^[0-9a-f]{128}$/.test(keep));

  // 1. 発行 → 同意 → トークン → MCP
  const { r, b } = await ok('vvauto1', S.LOCAL_PW);
  check('1. キー未発行の利用者がログインすると、自動発行して同意画面へ進む', r.consent, r.alert);
  const key = keyOf('vvauto1');
  check('1. Users の ApiKey に 128 桁の 16 進が書かれた', /^[0-9a-f]{128}$/.test(key));
  const used = await approveAndUse(b, r);
  check('1. トークンを取得でき、MCP の initialize が 200 で tools/list が 20 件', used.mcp === 200 && used.tools === 20, `mcp=${used.mcp} tools=${used.tools}`);
  check('1. 発行されたキーで、本体の API が StatusCode 200 を返す', await apiStatus(key) === 200, `status=${await apiStatus(key)}`);
  check('1. 別のキーは本体の API が拒否する（確認の対照）', await apiStatus('f'.repeat(128)) !== 200);

  // 2. 拒否リスト
  const denied = (await ok('vvauto2', S.LOCAL_PW)).r;
  check('2. 拒否リストの利用者は同意へ進めない', !denied.consent && denied.alert.length > 0, denied.alert.slice(0, 40));
  check('2. 拒否リストの利用者のキーは空のまま', keyOf('vvauto2') === '');

  // 3. API 禁止
  const noApi = (await ok('vvauto3', S.LOCAL_PW)).r;
  check('3. API 禁止の利用者は同意へ進めない', !noApi.consent && noApi.alert.length > 0, noApi.alert.slice(0, 40));
  check('3. API 禁止の利用者のキーは空のまま', keyOf('vvauto3') === '');

  // 4. 既存のキー
  const existing = await ok('vvlocal1', S.LOCAL_PW);
  check('4. キーのある利用者は、同意画面へ進む', existing.r.consent, existing.r.alert);
  await approveAndUse(existing.b, existing.r);
  check('4. 既存のキーは変わらない', keyOf('vvlocal1') === keep);

  // 2 回目のログインでも、発行済みのキーは変わらない
  const again = await ok('vvauto1', S.LOCAL_PW);
  check('1. 発行後の再ログインでも、キーは変わらない', again.r.consent && keyOf('vvauto1') === key);

  // 5. 証左とキーの非露出
  const evidencePath = path.join(evidenceDir, 'auto.jsonl');
  const evidenceText = fs.existsSync(evidencePath) ? fs.readFileSync(evidencePath, 'utf8') : '';
  const rows = evidenceText.split('\n').filter(Boolean).map(l => JSON.parse(l));
  const mine = rows.filter(x => x.userId === id1);
  const issued = mine.find(x => x.phase === 'result' && x.outcome === 'Issued');
  check('5. 証左に、vvauto1 の login_local の経路と Issued が残る', !!issued && issued.route === 'login_local' && issued.tenantId === 1 && mine.some(x => x.phase === 'attempt'), `${rows.length} 行`);
  const fingerprint = crypto.createHmac('sha256', Buffer.from(S.AUTO_HMAC_HEX, 'hex')).update('apikey-issue|' + key).digest('hex').slice(0, 32);
  check('5. 証左のフィンガープリントが、キーの HMAC の先頭 32 文字と一致する', !!issued && issued.fingerprint === fingerprint);
  check('5. 証左に、拒否・API 禁止・既存のキーの利用者の行がない', rows.every(x => [id1].includes(x.userId)), rows.map(x => x.userId).join(','));
  check('5. 証左にキーの値（128 桁の 16 進）がない', !anyKey.test(evidenceText) && !evidenceText.includes(key));
  const logs = wrapperLogsAll();
  check('5. Trace のログが取れている（MVC の実行ログがある）', /Executing action method/.test(logs) && logs.length > 5000, `${logs.length} 文字`);
  check('5. ラッパーのログ（Trace）に、発行されたキーと 128 桁の 16 進が 0 件', !logs.includes(key) && !anyKey.test(logs) && !logs.includes(keep));
  check('5. ラッパーのログに、監査（EventId 2211）が残る', /ApiKeyAutoIssueAudit|2211/.test(logs) && /login_local/.test(logs));
  check('5. トークンの応答に、キーがない', !used.tokenText.includes(key) && !anyKey.test(used.tokenText));
  const files = [];
  const walk = d => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const q = path.join(d, e.name); e.isDirectory() ? walk(q) : files.push(q); } };
  walk(path.join(W, 'wrapper', 'App_Data', 'Wrapper'));
  const stateLeaks = files.filter(f => fs.readFileSync(f).toString('latin1').includes(key));
  check('5. OAuth の状態（SQLite・鍵）に、キーが 0 件', files.length > 0 && stateLeaks.length === 0, `${files.length} ファイル`);
  const userCount = { pg: `SELECT count(*) FROM pg_roles WHERE rolname IN ('vv216_issuer','vv216_autoread')`, mssql: `SELECT count(*) FROM sys.database_principals WHERE name IN ('vv216_issuer','vv216_autoread')`, mysql: `SELECT count(*) FROM mysql.user WHERE user IN ('vv216_issuer','vv216_autoread')` }[L.kind];
  check('[権限] 書き込み用（vv216_issuer）と読み取り用（vv216_autoread）は、別の DB ユーザー', L.sql(userCount) === '2');
}

// LDAP で照合した利用者（経路 login_ldap）の自動発行（#415）。
async function autoissueldap() {
  const ls = ldapSecrets();
  const base = 'dc=example,dc=test';
  const keyOf = () => L.sql(`SELECT ${L.C('ApiKey')} FROM ${L.T('Users')} WHERE ${L.C('LoginId')} = 'ldapuser1'`);
  L.sql(`UPDATE ${L.T('Users')} SET ${L.C('ApiKey')} = '' WHERE ${L.C('LoginId')} = 'ldapuser1'`);
  const evidenceDir = path.join(W, 'wrapper', 'App_Data', 'evidence');
  fs.rmSync(evidenceDir, { recursive: true, force: true });
  fs.mkdirSync(evidenceDir, { recursive: true });
  startWrapper({
    PasswordLogin: { Provider: 'LDAP', MaxAttemptsPerIp: 500, MaxAttemptsPerLoginId: 500, MaxAttemptsPerLoginIdAndIp: 100,
      Ldap: { LdapSearchRoot: `ldaps://vv216-ldap:636/${base}`, LdapSearchProperty: 'uid', LdapSyncUser: `cn=search,${base}`, LdapSyncPassword: ls.LDAP_SEARCH_PASSWORD, CaCertificatePath: '/certs/ca.crt', TimeoutSeconds: 10 } },
    AutoIssueApiKey: { Enabled: true, EvidenceLogPath: '/app/App_Data/evidence/auto.jsonl' }
  }, {
    logLevel: 'Trace', readerRole: ['vv216_autoread', S.ROLE_AUTOREAD_PW],
    extraEnv: { MCP_GENERAL_AutoIssueApiKey__ConnectionString: connString('vv216_issuer', S.ROLE_ISSUER_PW), MCP_GENERAL_AutoIssueApiKey__HmacSecretHex: S.AUTO_HMAC_HEX }
  });
  await waitWrapper();
  check('[前提] ldapuser1 はキーが未発行', keyOf() === '');
  const bad = (await ok('ldapuser1', ls.LDAP_USER_PASSWORD + 'x')).r;
  check('LDAP の誤パスワードでは発行しない', !bad.consent && keyOf() === '');
  const { r, b } = await ok('ldapuser1', ls.LDAP_USER_PASSWORD);
  check('LDAP のログインで自動発行して同意画面へ進む', r.consent, r.alert);
  const key = keyOf();
  check('Users の ApiKey に 128 桁の 16 進が書かれた', /^[0-9a-f]{128}$/.test(key));
  const used = await approveAndUse(b, r);
  check('トークンを取得でき、MCP の initialize が 200 で tools/list が 20 件', used.mcp === 200 && used.tools === 20, `mcp=${used.mcp} tools=${used.tools}`);
  const rows = fs.readFileSync(path.join(evidenceDir, 'auto.jsonl'), 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
  check('証左の経路が login_ldap で Issued', rows.some(x => x.phase === 'result' && x.outcome === 'Issued' && x.route === 'login_ldap'), rows.map(x => `${x.route}:${x.phase}`).join(','));
  const logs = wrapperLogsAll();
  check('Trace のログに、発行されたキー・LDAP のパスワードがない', !logs.includes(key) && !logs.includes(ls.LDAP_USER_PASSWORD) && !/[0-9a-f]{128}/.test(logs));
}

// OIDC・SAML（Keycloak）でログインした利用者の自動発行（#415）。ラッパーと Keycloak は同じ URL（localhost:18217）で IdP に届く。
const KC = 'http://localhost:18217';
async function startKeycloak(adminPassword, userPassword, clientSecret) {
  try { docker('rm', '-f', 'vv216-keycloak'); } catch { /* なし */ }
  execFileSync('docker', ['run', '-d', '--name', 'vv216-keycloak', '--network', 'vv216-net', '-p', `127.0.0.1:${PORT}:8080`, '-p', '127.0.0.1:18217:18217',
    '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=kcadmin', '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD', '-e', 'KC_HTTP_PORT=18217', '-e', `KC_HOSTNAME=${KC}`, '-e', 'KC_HTTP_ENABLED=true',
    'quay.io/keycloak/keycloak:26.4', 'start-dev'], { env: { ...ENV, KC_BOOTSTRAP_ADMIN_PASSWORD: adminPassword }, stdio: ['ignore', 'pipe', 'pipe'] });
  for (let i = 0; i < 90; i++) {
    try { if ((await fetch(`${KC}/realms/master`)).ok) { break; } } catch { /* 待つ */ }
    await new Promise(r => setTimeout(r, 3000));
  }
  const token = (await (await fetch(`${KC}/realms/master/protocol/openid-connect/token`, { method: 'POST', body: new URLSearchParams({ grant_type: 'password', client_id: 'admin-cli', username: 'kcadmin', password: adminPassword }) })).json()).access_token;
  const admin = async (p, body) => {
    const res = await fetch(`${KC}/admin${p}`, { method: 'POST', headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' }, body: JSON.stringify(body) });
    if (!res.ok) { throw new Error(`Keycloak の設定に失敗しました（${p}: ${res.status}）`); }
  };
  await admin('/realms', { realm: 'vv216', enabled: true, sslRequired: 'none' });
  await admin('/realms/vv216/clients', { clientId: ISSUER + 'account/saml/metadata', protocol: 'saml', enabled: true, redirectUris: [ISSUER + 'account/saml/acs'],
    attributes: { 'saml.client.signature': 'false', 'saml.assertion.signature': 'true', 'saml.server.signature': 'true', 'saml.signature.algorithm': 'RSA_SHA256', saml_name_id_format: 'username', saml_force_name_id_format: 'true', 'saml.force.post.binding': 'true', saml_assertion_consumer_url_post: ISSUER + 'account/saml/acs', 'saml.authnstatement': 'true' } });
  await admin('/realms/vv216/clients', { clientId: 'vv216-wrapper', protocol: 'openid-connect', enabled: true, publicClient: false, secret: clientSecret, standardFlowEnabled: true, redirectUris: [ISSUER + 'account/oidc/callback'], attributes: { 'pkce.code.challenge.method': 'S256' } });
  await admin('/realms/vv216/users', { username: 'vvauto1', email: 'vvauto1@example.invalid', emailVerified: true, enabled: true, firstName: 'vvauto1', lastName: 'Test', credentials: [{ type: 'password', value: userPassword, temporary: false }] });
}

// 認可 → IdP のログイン画面の操作 → ラッパーの画面まで。
async function idpLogin(userPassword) {
  const b = new Browser();
  const kc = new Map();
  let url = authorizeUrl(), res;
  for (let i = 0; i < 6; i++) {
    res = await b.req(url);
    const location = res.headers.get('location');
    if (!location) { break; }
    url = new URL(location, url).href;
    if (url.startsWith(KC)) { break; }
  }
  const kcFetch = async (target, init = {}) => {
    const r = await fetch(target, { redirect: 'manual', ...init, headers: { cookie: [...kc].map(([k, v]) => `${k}=${v}`).join('; '), ...(init.headers || {}) } });
    for (const c of r.headers.getSetCookie()) { const [pair] = c.split(';'); const i = pair.indexOf('='); kc.set(pair.slice(0, i), pair.slice(i + 1)); }
    return r;
  };
  const loginHtml = await (await kcFetch(url)).text();
  const action = decode((loginHtml.match(/<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"/) || loginHtml.match(/<form[^>]*action="([^"]+)"[^>]*id="kc-form-login"/) || [])[1] || '');
  const post = await kcFetch(action, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ username: 'vvauto1', password: userPassword, credentialId: '' }).toString() });
  let back;
  if (post.status >= 300) {
    back = await b.req(post.headers.get('location'));
  } else {
    const html = await post.text();
    const value = name => decode((html.match(new RegExp(`name="${name}"\\s+value="([^"]*)"`, 'i')) || [])[1] || '');
    back = await b.post(ISSUER + 'account/saml/acs', { SAMLResponse: value('SAMLResponse'), RelayState: value('RelayState') });
  }
  while (back.headers.get('location')) { back = await b.req(new URL(back.headers.get('location'), ISSUER).href); }
  const html = await back.text();
  return { b, r: { html, consent: /name="ticket"/.test(html), alert: alertText(html) } };
}

async function autoissueidp() {
  const random = () => 'Aa1' + crypto.randomBytes(12).toString('hex');
  const userPassword = random(), clientSecret = random();
  await startKeycloak(random(), userPassword, clientSecret);
  const keyOf = () => L.sql(`SELECT ${L.C('ApiKey')} FROM ${L.T('Users')} WHERE ${L.C('LoginId')} = 'vvauto1'`);
  const modes = [
    ['login_idp_oidc', { LoginModes: ['Oidc'], Oidc: { Authority: `${KC}/realms/vv216`, ClientId: 'vv216-wrapper', ClientSecret: clientSecret, Scopes: ['profile'], MatchClaim: 'preferred_username' } }],
    ['login_idp_saml', { LoginModes: ['Saml'], Saml: { IdpEntityId: `${KC}/realms/vv216`, IdpMetadataUrl: `${KC}/realms/vv216/protocol/saml/descriptor`, MatchAttribute: '' } }]
  ];
  try {
    for (const [route, general] of modes) {
      L.sql(`UPDATE ${L.T('Users')} SET ${L.C('ApiKey')} = '' WHERE ${L.C('LoginId')} = 'vvauto1'`);
      const evidenceDir = path.join(W, 'wrapper', 'App_Data', 'evidence');
      fs.rmSync(evidenceDir, { recursive: true, force: true });
      fs.mkdirSync(evidenceDir, { recursive: true });
      startWrapper({ ...general, AutoIssueApiKey: { Enabled: true, EvidenceLogPath: '/app/App_Data/evidence/auto.jsonl' } }, {
        logLevel: 'Trace', readerRole: ['vv216_autoread', S.ROLE_AUTOREAD_PW], separatePasswordRole: false, netContainer: 'vv216-keycloak',
        extraEnv: { MCP_GENERAL_AutoIssueApiKey__ConnectionString: connString('vv216_issuer', S.ROLE_ISSUER_PW), MCP_GENERAL_AutoIssueApiKey__HmacSecretHex: S.AUTO_HMAC_HEX }
      });
      await waitWrapper();
      const { b, r } = await idpLogin(userPassword);
      check(`[${route}] IdP のログインで自動発行して同意画面へ進む`, r.consent, r.alert);
      const key = keyOf();
      check(`[${route}] Users の ApiKey に 128 桁の 16 進が書かれた`, /^[0-9a-f]{128}$/.test(key));
      const used = await approveAndUse(b, r);
      check(`[${route}] トークンを取得でき、MCP の initialize が 200 で tools/list が 20 件`, used.mcp === 200 && used.tools === 20, `mcp=${used.mcp} tools=${used.tools}`);
      const rows = fs.readFileSync(path.join(evidenceDir, 'auto.jsonl'), 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
      check(`[${route}] 証左の経路が一致して Issued`, rows.some(x => x.phase === 'result' && x.outcome === 'Issued' && x.route === route), rows.map(x => `${x.route}:${x.phase}`).join(','));
      const logs = wrapperLogsAll();
      check(`[${route}] Trace のログに、発行されたキーがない`, !logs.includes(key) && !/[0-9a-f]{128}/.test(logs));
    }
  } finally {
    try { docker('rm', '-f', 'vv216-wrapper', 'vv216-keycloak'); } catch { /* なし */ }
  }
}

// API キーモードの 2 段階目（#298、#415）。TOTP の秘密は Pleasanter 本体の登録画面で発行させ、ラッパーはそれを Users から読んで照合する。
async function apikeytotp() {
  const { chromium } = require(process.env.PLAYWRIGHT_CORE);
  const security = path.join(W, 'pg', 'Parameters', 'Security.json');
  const original = fs.readFileSync(security, 'utf8');
  const column = name => L.sql(`SELECT ${L.C(name)} FROM ${L.T('Users')} WHERE ${L.C('LoginId')} = 'vvtotp1'`);
  L.sql(`UPDATE ${L.T('Users')} SET ${L.C('SecretKey')} = NULL, ${L.C('EnableSecretKey')} = false WHERE ${L.C('LoginId')} = 'vvtotp1'`);
  const restartApp = async () => {
    docker('restart', 'vv216-pg-app');
    const port = docker('port', 'vv216-pg-app', '8080/tcp').split('\n')[0].split(':').pop().trim();
    for (let i = 0; i < 90; i++) {
      try {
        if ((await fetch(`http://127.0.0.1:${port}/users/login`)).ok) {
          // 再起動で公開ポートが変わるため、後続のコマンドが読む ports.env も直す。
          const portsFile = path.join(W, 'pg', 'ports.env');
          fs.writeFileSync(portsFile, fs.readFileSync(portsFile, 'utf8').replace(/APPPORT=\d+/, `APPPORT=${port}`));
          return `http://127.0.0.1:${port}`;
        }
      } catch { /* 待つ */ }
      await new Promise(r => setTimeout(r, 2000));
    }
    throw new Error('Pleasanter が応答しません');
  };
  let seed = '';
  try {
    const changed = original.replace(/("SecondaryAuthentication"\s*:\s*\{\s*"Mode"\s*:\s*)"[^"]*"(\s*,\s*"NotificationType"\s*:\s*)"[^"]*"/, '$1"DefaultEnable"$2"Totp"');
    if (changed === original) { throw new Error('Security.json を書き換えられません'); }
    fs.writeFileSync(security, changed);
    const origin = await restartApp();
    const browser = await chromium.launch({ channel: 'msedge', headless: true });
    const page = await (await browser.newContext({ locale: 'ja-JP' })).newPage();
    await page.goto(origin + '/users/login');
    await page.locator('#Users_LoginId').fill('vvtotp1');
    await page.locator('#Users_Password').fill(S.LOCAL_PW);
    await page.locator('#Login').click();
    await page.locator('#qrCodeText').waitFor();
    seed = column('SecretKey');
    await page.locator('#FirstTotpAuthenticationCode').click();
    await page.keyboard.type(currentCode(seed));
    await page.locator('#SecondaryAuthenticate').click();
    for (let i = 0; i < 40 && column('EnableSecretKey') !== 't'; i++) { await page.waitForTimeout(500); }
    await browser.close();
    check('[前提] Pleasanter の登録画面で TOTP を登録した（SecretKey は本体が発行、EnableSecretKey が true）', seed.length >= 16 && column('EnableSecretKey') === 't', `秘密の長さ ${seed.length}`);
  } finally {
    fs.writeFileSync(security, original);
    await restartApp();
  }

  const keyOf = id => L.sql(`SELECT ${L.C('ApiKey')} FROM ${L.T('Users')} WHERE ${L.C('LoginId')} = '${id}'`);
  const key = keyOf('vvtotp1');
  const otherKey = keyOf('vvlocal1');
  startWrapper({ LoginModes: ['ApiKey'], Totp: { Enabled: true, MaxAttemptsPerUser: 100, MaxAttemptsPerIp: 500 } }, { logLevel: 'Trace', separatePasswordRole: false, totpRole: true });
  await waitWrapper();
  const login = async apiKey => {
    const b = new Browser();
    const html = await (await b.req(authorizeUrl())).text();
    const action = decode((html.match(/<form[^>]*action="([^"]*account\/login[^"]*)"/) || [])[1] || '');
    const post = await b.post(action, { __RequestVerificationToken: hidden(html, '__RequestVerificationToken'), requestTicket: hidden(html, 'requestTicket'), decision: 'login', apiKey });
    const body = await post.text();
    return { b, r: { html: body, consent: /name="ticket"/.test(body), alert: alertText(body) } };
  };
  const first = await login(key);
  check('API キーの確認のあと、同意ではなくコードの入力画面になる', asksCode(first.r), first.r.alert);
  const bad = await submitCode(first.b, first.r, wrongCode(seed));
  check('誤ったコードは拒否される', !bad.consent && /コードが正しくありません/.test(bad.alert), bad.alert.slice(0, 40));
  const code = currentCode(seed);
  const good = await submitCode(first.b, bad.prompt ? bad : first.r, code);
  check('本体が登録した秘密のコードで同意画面へ進む', good.consent, good.alert);
  const used = await approveAndUse(first.b, good);
  check('トークンを取得でき、MCP の initialize が 200 で tools/list が 20 件', used.mcp === 200 && used.tools === 20, `mcp=${used.mcp} tools=${used.tools}`);
  const second = await login(key);
  const replay = await submitCode(second.b, second.r, code);
  check('使用済みのコードの再利用は拒否される', !replay.consent && /コードが正しくありません/.test(replay.alert), replay.alert.slice(0, 40));
  const unregistered = await login(otherKey);
  const refused = await submitCode(unregistered.b, unregistered.r, '000000');
  check('TOTP が未登録の利用者は、コードを送ると未登録の案内になり、同意に進めない', !unregistered.r.consent && !refused.consent && /認証アプリが登録されていません/.test(refused.alert), refused.alert.slice(0, 40));
  const logs = wrapperLogsAll();
  check('Trace のログに、秘密・使用したコード・API キーがない', ![seed, code, key, otherKey].some(x => logs.includes(x)));
}

(async () => {
  const cmd = process.argv[4];
  if (cmd === 'setup') { await setup(); }
  else if (cmd === 'roles') { roles(); }
  else if (cmd === 'local') { await local(); }
  else if (cmd === 'limit') { await limit(); }
  else if (cmd === 'apikey') { await apikey(); }
  else if (cmd === 'ldap') { await ldap(); }
  else if (cmd === 'totp') { await totp(); }
  else if (cmd === 'config') { await config(); }
  else if (cmd === 'autoissue') { await autoissue(); }
  else if (cmd === 'autoissueldap') { await autoissueldap(); }
  else if (cmd === 'apikeytotp') { await apikeytotp(); }
  else if (cmd === 'autoissueidp') { await autoissueidp(); }
  else { console.log('unknown command'); process.exit(2); }
  const ng = checks.filter(c => !c[1]);
  if (checks.length) { console.log(`\n${checks.length - ng.length}/${checks.length} 項目 OK`); }
  process.exit(ng.length ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
