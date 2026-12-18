// #212 通し確認: Pleasanter のログイン → 同意 → トークン → POST /mcp を、nginx の同一ドメイン構成で通す。
// 使い方: PLAYWRIGHT_CORE=<playwright-core のパス> node e2e.cjs <workdir> <setup|flow|ip>
//   setup: 管理者のパスワード変更、検証用ユーザー 2 人の作成、各人の API キーの発行（キーは出力しない）
//   flow:  ログイン再利用モードの通し確認（未ログイン・ログイン済み・別人への切り替え・API 無効）
//   ip:    flow の前に Pleasanter の IP 制限を設定した環境で、X-Forwarded-For の扱いを確認する
// 秘密は workdir の secrets.env から読む。画面・応答は要約だけを出力し、Cookie・キー・コードの値は出さない。
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const VV = process.env.VV || 'vv212';
const workdir = path.resolve(process.argv[2] || '.');
const mode = process.argv[3] || 'flow';
const secrets = Object.fromEntries(fs.readFileSync(path.join(workdir, 'secrets.env'), 'utf8').split(/\r?\n/).filter(Boolean).map(l => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
const { chromium } = require(process.env.PLAYWRIGHT_CORE || path.join(workdir, 'browser/node_modules/playwright-core'));
const BASE = process.env.BASE || 'http://localhost:18212';
const MCP = process.env.MCP_PATH || '/mcp';
const CALLBACK = 'http://localhost:18299/callback';

const psql = q => execFileSync('docker', ['exec', VV + '-pg', 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'Implem.Pleasanter', '-At', '-c', q],
  { encoding: 'utf8', env: { ...process.env, MSYS_NO_PATHCONV: '1' } }).trim();
const userApiKey = loginId => psql(`SELECT coalesce("ApiKey",'') FROM "Implem.Pleasanter"."Users" WHERE "LoginId"='${loginId}'`);
const tenantDisableApi = v => psql(`UPDATE "Implem.Pleasanter"."Tenants" SET "DisableApi"=${v} WHERE "TenantId"=1`);
const show = (label, o) => console.log(label, typeof o === 'string' ? o : JSON.stringify(o));
const checks = [];
const check = (name, ok, detail = '') => { checks.push([name, ok]); console.log(ok ? 'OK  ' : 'NG  ', name, detail); };
const wrapperLogs = () => execFileSync('docker', ['logs', VV + '-wrapper'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });

async function launch() { return chromium.launch(require('../browser-launch.cjs').launchOptions()); }
async function login(page, loginId, password) {
  await page.locator('#Users_LoginId').fill(loginId);
  await page.locator('#Users_Password').fill(password);
  await page.locator('[data-action="Authenticate"]').click();
  await page.waitForLoadState('networkidle');
}
async function plainLogin(page, loginId, password) { await page.goto(BASE + '/users/login'); await login(page, loginId, password); }
async function createApiKey(ctx) {
  const r = await ctx.request.post(BASE + '/users/createapikey', { data: 'ControlId=CreateApiKey', headers: { 'content-type': 'application/x-www-form-urlencoded' } });
  return r.status();
}

async function setup() {
  const b = await launch();
  let ctx = await b.newContext(); let page = await ctx.newPage();
  await plainLogin(page, 'Administrator', 'pleasanter');
  await page.locator('#Users_ChangedPassword').fill(secrets.ADMIN_PASSWORD);
  await page.locator('#Users_ChangedPasswordValidator').fill(secrets.ADMIN_PASSWORD);
  await page.locator('[data-action="ChangePasswordAtLogin"]').click();
  await page.waitForLoadState('networkidle');
  await plainLogin(page, 'Administrator', secrets.ADMIN_PASSWORD);
  show('管理者のキー発行', await createApiKey(ctx));
  const adminKey = userApiKey('Administrator');
  for (const [loginId, name, pw] of [['vvuser1', 'User One', secrets.USER1_PASSWORD], ['vvuser2', 'User Two', secrets.USER2_PASSWORD]]) {
    const r = await fetch(BASE + '/api/users/create', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ApiVersion: 1.1, ApiKey: adminKey, LoginId: loginId, Name: name, Password: pw, TenantId: 1 }) });
    show('作成 ' + loginId, r.status);
  }
  await ctx.close();
  // vvuser1 は API キーを発行する。vvuser2 は発行しない（未発行の確認用）。
  ctx = await b.newContext(); page = await ctx.newPage();
  await plainLogin(page, 'vvuser1', secrets.USER1_PASSWORD);
  show('vvuser1 のキー発行', await createApiKey(ctx));
  show('キーあり', { vvuser1: userApiKey('vvuser1').length === 128, vvuser2: userApiKey('vvuser2').length === 128 });
  await b.close();
}

async function register() {
  const r = await fetch(BASE + '/connect/register', { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_name: 'vv212', redirect_uris: [CALLBACK], grant_types: ['authorization_code'], response_types: ['code'], token_endpoint_auth_method: 'none' }) });
  return (await r.json()).client_id;
}
function authUrl(clientId) {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const q = new URLSearchParams({ client_id: clientId, response_type: 'code', redirect_uri: CALLBACK, scope: 'mcp', state: 's212', code_challenge: challenge, code_challenge_method: 'S256', resource: BASE + MCP });
  return { url: BASE + '/connect/authorize?' + q, verifier };
}
async function catchCallback(ctx) {
  let callback = null;
  await ctx.route(CALLBACK + '**', route => { callback = route.request().url(); route.fulfill({ status: 200, body: 'callback' }); });
  return () => callback;
}
async function mcp(token, body, session) {
  const res = await fetch(BASE + MCP, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: 'Bearer ' + token, ...(session ? { 'mcp-session-id': session } : {}) }, body: JSON.stringify(body) });
  const text = await res.text();
  return { status: res.status, type: res.headers.get('content-type'), session: res.headers.get('mcp-session-id'), text };
}
const sse = text => { const m = text.split('\n').find(l => l.startsWith('data:')); return JSON.parse((m || text).replace(/^data:\s*/, '')); };

async function flow() {
  const b = await launch();
  const clientId = await register();
  const hexKeys = ['vvuser1', 'vvuser2'].map(userApiKey).filter(Boolean);

  // S1 未ログイン → Pleasanter のログイン → 同意 → コード
  let ctx = await b.newContext(); let page = await ctx.newPage(); let cb = await catchCallback(ctx);
  const { url, verifier } = authUrl(clientId);
  await page.goto(url);
  const loginUrl = page.url();
  check('S1 未ログインは Pleasanter のログイン画面へ転送（戻り先はパスだけ）', loginUrl.startsWith(BASE + '/users/login') && /ReturnUrl=%2Faccount%2Fpleasanter/i.test(loginUrl), loginUrl.replace(/requestTicket(=|%3D)[^&]*/i, 'requestTicket=…').slice(0, 140));
  await login(page, 'vvuser1', secrets.USER1_PASSWORD);
  check('S1 ログイン後にラッパーの同意画面へ戻る', page.url().startsWith(BASE + '/account/pleasanter') && await page.locator('button[value=approve]').count() === 1, page.url().replace(/requestTicket=[^&]*/, 'requestTicket=…').slice(0, 100));
  const html = await page.content();
  check('S1 同意画面にログイン ID が出て、キー・Cookie の値は出ない', html.includes('vvuser1') && !hexKeys.some(k => html.includes(k)));
  await page.locator('button[value=approve]').click(); await page.waitForTimeout(2500);
  await page.waitForLoadState('networkidle');
  const code = cb() && new URL(cb()).searchParams.get('code');
  check('S1 同意後に戻り先へコードと state が届く', !!code && new URL(cb()).searchParams.get('state') === 's212');

  // S2 トークン → MCP
  const tk = await fetch(BASE + '/connect/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: CALLBACK, client_id: clientId, code_verifier: verifier, resource: BASE + MCP }) });
  const tj = await tk.json();
  check('S2 トークンを発行し、API キーを含まない', tk.status === 200 && !!tj.access_token && !hexKeys.some(k => JSON.stringify(tj).includes(k)), Object.keys(tj).join(','));
  const init = await mcp(tj.access_token, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'vv212', version: '1' } } });
  check('S2 POST /mcp initialize が 200（ラッパー経由で Pleasanter の MCP）', init.status === 200 && /event-stream|json/.test(init.type || ''), `${init.status} ${init.type}`);
  const tools = await mcp(tj.access_token, { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }, init.session);
  let count = -1; try { count = sse(tools.text).result.tools.length; } catch { /* 要約のみ */ }
  check('S2 tools/list でツールを取得', tools.status === 200 && count > 0, `status ${tools.status} ツール数 ${count}`);
  const noToken = await mcp('invalid', { jsonrpc: '2.0', id: 3, method: 'tools/list' });
  check('S2 不正なトークンは 401', noToken.status === 401, String(noToken.status));
  const direct = await fetch(BASE + '/mcp', { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': userApiKey('vvuser1'), accept: 'application/json, text/event-stream' }, body: '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' });
  if (MCP === '/mcp') {
    check('S2 公開側の /mcp は API キーの直接接続を受け付けない（ラッパーの OAuth を迂回できない）', direct.status === 401, String(direct.status));
  } else {
    // 公開パスを変えた構成では、/mcp は Pleasanter 標準の MCP へ届く（API キーでの直接接続は Pleasanter の標準機能）。
    check('S2 公開パスを変えた構成では、/mcp は Pleasanter 標準の MCP へ届く（ラッパーの公開パスと重ならない）', direct.status === 200, String(direct.status));
  }

  // S8 静的ファイル: ラッパーの画面は /account/assets/、Pleasanter の画面は /assets/ で、振り分けの個別指定なしに両方が取得できる
  const css = await fetch(BASE + '/account/assets/app.css'); const font = await fetch(BASE + '/account/assets/fonts/ZenKakuGothicNew-Regular.latin.woff2');
  const plCss = await fetch(BASE + '/assets/css/style.min.css'); const oldCss = await fetch(BASE + '/assets/app.css');
  check('S8 ラッパーの静的ファイルは /account/assets/ で取得でき、Pleasanter の /assets/ とは重ならない',
    css.status === 200 && /css/.test(css.headers.get('content-type') || '') && font.status === 200 && plCss.status === 200 && /css/.test(plCss.headers.get('content-type') || '') && oldCss.status !== 200,
    `wrapper css ${css.status} font ${font.status} / pleasanter css ${plCss.status}`);

  // S3 ログイン済みなら Pleasanter のログインを経ずに同意へ
  const again = authUrl(clientId);
  const visited = []; page.on('framenavigated', f => { if (f === page.mainFrame()) { visited.push(new URL(f.url()).pathname); } });
  await page.goto(again.url);
  check('S3 ログイン済みはログイン画面を経ずに同意画面', !visited.includes('/users/login') && await page.locator('button[value=approve]').count() === 1, visited.join(' > '));

  // S4 同意画面の表示後に別人へ切り替え → 拒否
  const page2 = await ctx.newPage();
  await page2.goto(BASE + '/users/logout'); await page2.waitForLoadState('networkidle');
  await page2.goto(BASE + '/users/login'); await login(page2, 'vvuser2', secrets.USER2_PASSWORD);
  const before = cb();
  const seen = []; page.on('response', r => { seen.push(r.status() + ' ' + new URL(r.url()).pathname); });
  await page.locator('button[value=approve]').click(); await page.waitForTimeout(2500);
  // Pleasanter のログアウトは同じホストの Cookie（ラッパーの CSRF 用 Cookie を含む）も消すため、CSRF の検証で拒否される。本文のない 400 ではなく案内画面（#229）を返す。
  // 再確認での別人の拒否（多重の防御）は単体テストで確かめる。
  check('S4 ログアウトして別人でログインした後の同意の確定は拒否され、案内画面が出る（コードは発行されない）', cb() === before && seen.some(x => /^400 \/account\/consent/.test(x)) && await page.locator('.alert[role=alert]').count() === 1, seen.join(' > '));
  await ctx.close();

  // S5 API キー未発行の利用者（vvuser2）
  ctx = await b.newContext(); page = await ctx.newPage();
  await page.goto(authUrl(clientId).url); await login(page, 'vvuser2', secrets.USER2_PASSWORD);
  check('S5 API キー未発行の利用者は同意に進まず案内を表示', await page.locator('button[value=approve]').count() === 0 && await page.locator('.alert[role=alert]').count() === 1);
  await ctx.close();

  // S6 テナントの API 無効（403）は一般的な案内。内部ログには区別して残る
  ctx = await b.newContext(); page = await ctx.newPage();
  await plainLogin(page, 'vvuser1', secrets.USER1_PASSWORD);
  tenantDisableApi(true);
  try {
    await page.goto(authUrl(clientId).url);
    const body = await page.locator('.alert[role=alert]').innerText().catch(() => '');
    check('S6 API 無効のときは一般的な案内（403 とは書かない）', body.length > 0 && !/403|API/.test(body.replace(/APIキー|API キー/g, '')), body);
  } finally { tenantDisableApi(false); }
  check('S6 内部ログに ApiUnavailable が残り、Cookie の値は残らない', /ApiUnavailable/.test(wrapperLogs()) && !/AspNetCore\.Cookies=[A-Za-z0-9_-]{20}/.test(wrapperLogs()));
  await ctx.close();

  // S7 Cookie が届かない（別ホスト名）構成では転送を繰り返さず案内する
  ctx = await b.newContext(); page = await ctx.newPage();
  await page.goto(BASE + '/users/login'); await login(page, 'vvuser1', secrets.USER1_PASSWORD);
  const ticketUrl = authUrl(clientId).url;
  await page.goto(ticketUrl);
  await ctx.clearCookies({ name: '.AspNetCore.Cookies' });
  await page.goto(ticketUrl);
  check('S7 Cookie が無いとログインへ転送され、戻っても無ければ案内で止まる（ループしない）', await page.locator('.alert[role=alert]').count() === 1 || page.url().includes('/users/login'), page.url().slice(0, 60));
  await b.close();

  const ng = checks.filter(([, ok]) => !ok);
  console.log(`\n結果: ${checks.length - ng.length}/${checks.length} 成功`);
  process.exit(ng.length ? 1 : 0);
}

// Pleasanter の Security.json に AllowIpAddresses（nginx が見る利用者の IP だけ）を設定した環境で、ラッパーから本体への X-Forwarded-For を確認する。
// 引数 allow: ラッパーに TrustedProxyAddresses を設定済み（利用者の IP を渡す）→ 同意画面まで進む。
// 引数 deny: 未設定（渡さない）→ ラッパーの IP が許可外で 403 となり、一般的な案内になる。
async function ip(expect) {
  const b = await launch();
  const clientId = await register();
  const ctx = await b.newContext(); const page = await ctx.newPage();
  await plainLogin(page, 'vvuser1', secrets.USER1_PASSWORD);
  await page.goto(authUrl(clientId).url);
  const consent = await page.locator('button[value=approve]').count() === 1;
  const alertText = await page.locator('.alert[role=alert]').innerText().catch(() => '');
  check(`IP 制限（${expect}）`, expect === 'allow' ? consent : (!consent && alertText.length > 0), consent ? '同意画面' : alertText);
  console.log('ログ:', (wrapperLogs().match(/本人確認ができません（\w+）/g) || []).slice(-1).join(''));
  await b.close();
  process.exit(checks.every(([, ok]) => ok) ? 0 : 1);
}

(async () => {
  if (mode === 'setup') { await setup(); } else if (mode === 'ip') { await ip(process.argv[4] || 'allow'); } else { await flow(); }
})().catch(e => { console.error('例外', e.message); process.exit(2); });
