// #221 通し確認: ログイン再利用モードでの createapikey による API キーの自動発行を、nginx の同一ドメイン構成で通す。
// 使い方: PLAYWRIGHT_CORE=<playwright-core のパス> VV=vv221 BASE=http://localhost:18221 node createapikey.cjs <workdir> <setup|flow>
//   setup: e2e.cjs の setup のあとに、キー未発行の利用者（vvuser3〜vvuser5）を作る（vvuser1 はキーあり、vvuser2 はキーなし）
//   flow:  発行の確認画面 → 実行 → 同意 → トークン → MCP、既存キーの利用者、API 禁止（403 相当）、本体の createapikey との列の比較
// ラッパーは Trace ログ（WRAPPER_ENV='-e Logging__LogLevel__Default=Trace'）で動かしておく。
// 秘密は workdir の secrets.env から読む。出力は要約だけで、キー・Cookie・コードの値は出さない。
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const VV = process.env.VV || 'vv221';
const workdir = path.resolve(process.argv[2] || '.');
const mode = process.argv[3] || 'flow';
const secrets = Object.fromEntries(fs.readFileSync(path.join(workdir, 'secrets.env'), 'utf8').split(/\r?\n/).filter(Boolean).map(l => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
const { chromium } = require(process.env.PLAYWRIGHT_CORE || path.join(workdir, 'browser/node_modules/playwright-core'));
const BASE = process.env.BASE || 'http://localhost:18221';
const CALLBACK = 'http://localhost:18299/callback';
const env = { ...process.env, MSYS_NO_PATHCONV: '1' };

const psql = q => execFileSync('docker', ['exec', VV + '-pg', 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'Implem.Pleasanter', '-At', '-c', q], { encoding: 'utf8', env }).trim();
const userApiKey = loginId => psql(`SELECT coalesce("ApiKey",'') FROM "Implem.Pleasanter"."Users" WHERE "LoginId"='${loginId}'`);
// ApiKey は値を出さず、有無だけにした行（列名 → 文字列）。
const userRow = loginId => JSON.parse(psql(`SELECT (to_jsonb(u) - 'ApiKey') || jsonb_build_object('ApiKey', CASE WHEN coalesce(u."ApiKey",'')='' THEN '' ELSE '<set>' END) FROM "Implem.Pleasanter"."Users" u WHERE "LoginId"='${loginId}'`));
const changed = (a, b) => Object.keys(b).filter(k => JSON.stringify(a[k]) !== JSON.stringify(b[k])).sort();
const tenantDisableApi = v => psql(`UPDATE "Implem.Pleasanter"."Tenants" SET "DisableApi"=${v} WHERE "TenantId"=1`);
const logsAll = () => { const r = require('child_process').spawnSync('docker', ['logs', VV + '-wrapper'], { encoding: 'utf8', maxBuffer: 1 << 28 }); return r.stdout + r.stderr; };
const stateHas = needle => { try { execFileSync('docker', ['exec', VV + '-wrapper', 'grep', '-rlaF', needle, '/app/App_Data/Wrapper'], { env }); return true; } catch { return false; } };
const checks = [];
const check = (name, ok, detail = '') => { checks.push([name, ok]); console.log(ok ? 'OK  ' : 'NG  ', name, detail); };

async function launch() { return chromium.launch(require('../browser-launch.cjs').launchOptions()); }
async function login(page, loginId, password) {
  await page.locator('#Users_LoginId').fill(loginId);
  await page.locator('#Users_Password').fill(password);
  await page.locator('[data-action="Authenticate"]').click();
  await page.waitForLoadState('networkidle');
}
async function register() {
  const r = await fetch(BASE + '/connect/register', { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_name: 'vv221', redirect_uris: [CALLBACK], grant_types: ['authorization_code'], response_types: ['code'], token_endpoint_auth_method: 'none' }) });
  return (await r.json()).client_id;
}
function authUrl(clientId) {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const q = new URLSearchParams({ client_id: clientId, response_type: 'code', redirect_uri: CALLBACK, scope: 'mcp', state: 's221', code_challenge: challenge, code_challenge_method: 'S256', resource: BASE + '/mcp' });
  return { url: BASE + '/connect/authorize?' + q, verifier };
}
async function catchCallback(ctx) {
  let callback = null;
  await ctx.route(CALLBACK + '**', route => { callback = route.request().url(); route.fulfill({ status: 200, body: 'callback' }); });
  return () => callback;
}
async function mcp(token, body, session) {
  const res = await fetch(BASE + '/mcp', { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: 'Bearer ' + token, ...(session ? { 'mcp-session-id': session } : {}) }, body: JSON.stringify(body) });
  return { status: res.status, session: res.headers.get('mcp-session-id'), text: await res.text() };
}

async function setup() {
  const b = await launch();
  const ctx = await b.newContext(); const page = await ctx.newPage();
  await page.goto(BASE + '/users/login'); await login(page, 'Administrator', secrets.ADMIN_PASSWORD);
  const r = await ctx.request.post(BASE + '/users/createapikey', { data: 'ControlId=CreateApiKey', headers: { 'content-type': 'application/x-www-form-urlencoded' } });
  const adminKey = userApiKey('Administrator');
  console.log('管理者のキー', r.status(), adminKey.length === 128);
  for (const n of [3, 4, 5]) {
    const res = await fetch(BASE + '/api/users/create', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ApiVersion: 1.1, ApiKey: adminKey, LoginId: 'vvuser' + n, Name: 'User ' + n, Password: secrets.USER1_PASSWORD, TenantId: 1 }) });
    console.log('作成 vvuser' + n, res.status);
  }
  await b.close();
}

async function flow() {
  const b = await launch();
  const clientId = await register();
  const pw = secrets.USER1_PASSWORD;
  const pw2 = secrets.USER2_PASSWORD;

  // C0 本体の createapikey（利用者本人の画面操作と同じ Cookie 呼び出し）で vvuser4 を発行し、列の変化の基準にする
  let ctx = await b.newContext(); let page = await ctx.newPage();
  await page.goto(BASE + '/users/login'); await login(page, 'vvuser4', pw);
  const before4 = userRow('vvuser4');
  const direct = await ctx.request.post(BASE + '/users/createapikey', { data: 'ControlId=CreateApiKey', headers: { 'content-type': 'application/x-www-form-urlencoded' } });
  const after4 = userRow('vvuser4');
  const baseline = changed(before4, after4);
  const directKey = userApiKey('vvuser4');
  console.log('基準（本体の画面操作）', direct.status(), '変化した列:', baseline.join(','));
  check('C0 本体の createapikey の応答に、発行されたキー（128 桁の 16 進）が含まれる', /[0-9a-f]{128}/.test(await direct.text()));
  await ctx.close();

  // C1 キー未発行（vvuser2）: 確認画面 → 実行 → 同意 → コード → トークン → MCP
  ctx = await b.newContext(); page = await ctx.newPage(); let cb = await catchCallback(ctx);
  const a1 = authUrl(clientId);
  const logsBefore = logsAll();
  await page.goto(a1.url); await login(page, 'vvuser2', pw2);
  const before2 = userRow('vvuser2'); // ログイン（LastLoginTime・NumberOfLogins の更新）のあと、実行の前
  check('C1 確認画面が出る（実行ボタンがあり、同意のボタンはまだ無い）', await page.locator('button[value=create]').count() === 1 && await page.locator('button[value=approve]').count() === 0, page.url().replace(/requestTicket=[^&]*/, 'requestTicket=…').slice(0, 80));
  const offerText = await page.locator('main').innerText();
  console.log('確認画面の本文:', offerText.replace(/\s+/g, ' ').slice(0, 400));
  check('C1 確認画面の時点ではキーは未発行で、監査も出ていない', userApiKey('vvuser2') === '' && !/監査: API キーの発行を要求/.test(logsAll().slice(logsBefore.length)));
  check('C1 確認画面の言語切り替えは関係なく、ログイン ID が出る', (await page.content()).includes('vvuser2'));
  await page.locator('button[value=create]').click(); await page.waitForLoadState('networkidle');
  const key2 = userApiKey('vvuser2');
  check('C1 実行後に Users.ApiKey が 128 桁になり、同意画面へ進む', key2.length === 128 && await page.locator('button[value=approve]').count() === 1);
  const html = await page.content();
  check('C1 画面にキーが出ない', !html.includes(key2));
  await page.locator('button[value=approve]').click(); await page.waitForTimeout(2500); await page.waitForLoadState('networkidle');
  const code = cb() && new URL(cb()).searchParams.get('code');
  check('C1 同意後に戻り先へコードが届く', !!code);
  const tk = await fetch(BASE + '/connect/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: CALLBACK, client_id: clientId, code_verifier: a1.verifier, resource: BASE + '/mcp' }) });
  const tkText = await tk.text(); const tj = JSON.parse(tkText);
  check('C1 トークンを発行し、キーを含まない', tk.status === 200 && !!tj.access_token && !tkText.includes(key2));
  const init = await mcp(tj.access_token, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'vv221', version: '1' } } });
  const tools = await mcp(tj.access_token, { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }, init.session);
  check('C1 発行したキーで MCP に接続できる（initialize 200、tools/list 200）', init.status === 200 && tools.status === 200, `${init.status} ${tools.status}`);
  const after2 = userRow('vvuser2');
  const wrapperChanged = changed(before2, after2);
  console.log('ラッパー経由で変化した列:', wrapperChanged.join(','));
  check('C1 ラッパー経由で変化した列が、本体の createapikey の画面操作と同じ', JSON.stringify(wrapperChanged) === JSON.stringify(baseline), `${wrapperChanged.join(',')} / ${baseline.join(',')}`);
  await ctx.close();

  // C2 既存のキーがある利用者（vvuser1）には呼ばず、キーは変わらない
  ctx = await b.newContext(); page = await ctx.newPage(); cb = await catchCallback(ctx);
  const key1 = userApiKey('vvuser1');
  const log2 = logsAll();
  await page.goto(authUrl(clientId).url); await login(page, 'vvuser1', pw);
  const before1 = userRow('vvuser1');
  await page.goto(authUrl(clientId).url);
  check('C2 既存のキーがある利用者は確認画面を経ずに同意画面（実行ボタンなし）', await page.locator('button[value=approve]').count() === 1 && await page.locator('button[value=create]').count() === 0);
  check('C2 既存のキーは変わらず、Users の行も変わらない', userApiKey('vvuser1') === key1 && changed(before1, userRow('vvuser1')).length === 0);
  check('C2 createapikey を呼んでいない（監査が増えていない）', !/監査: API キーの発行を要求/.test(logsAll().slice(log2.length)));
  await ctx.close();

  // C3 API 禁止: 確認画面のあとで、テナントの DisableApi を true にして実行する
  ctx = await b.newContext(); page = await ctx.newPage();
  await page.goto(authUrl(clientId).url); await login(page, 'vvuser5', pw);
  check('C3 確認画面が出る', await page.locator('button[value=create]').count() === 1);
  tenantDisableApi(true);
  const log3 = logsAll();
  try {
    await page.locator('button[value=create]').click(); await page.waitForLoadState('networkidle');
    const alert = await page.locator('.alert[role=alert]').innerText().catch(() => '');
    console.log('案内:', alert);
    const text3 = logsAll().slice(log3.length);
    console.log('ログ:', (text3.match(/createapikey でキーを確認できません[^\n]*/g) || []).join(' | '));
    check('C3 キーは発行されず、案内が出て、同意に進まない', userApiKey('vvuser5') === '' && alert.length > 0 && await page.locator('button[value=approve]').count() === 0);
    check('C3 API 禁止の状態では、実行の確定時の本人確認（403）で止まり、createapikey を呼んでいない（監査が増えていない）', !/監査: API キーの発行を要求/.test(text3));
  } finally { tenantDisableApi(false); }
  // 再試行: 本人確認からやり直して確認画面が再び出る（自動では呼ばない）→ 実行して成功
  const retry = page.locator('form[action^="/account/pleasanter"] button');
  if (await retry.count() > 0) { await retry.first().click(); await page.waitForLoadState('networkidle'); }
  check('C3 再試行で確認画面が再び出る（自動では呼ばない）', await page.locator('button[value=create]').count() === 1 && userApiKey('vvuser5') === '');
  if (await page.locator('button[value=create]').count() === 1) {
    await page.locator('button[value=create]').click(); await page.waitForLoadState('networkidle');
    check('C3 API を戻して再実行すると発行され、同意画面へ進む', userApiKey('vvuser5').length === 128 && await page.locator('button[value=approve]').count() === 1);
  }
  await ctx.close();

  // C5 本体の createapikey 自体の応答（直接呼び出し。ラッパーを通さない）。ステータスだけを見る。vvuser4 は使い捨ての利用者。
  ctx = await b.newContext(); page = await ctx.newPage();
  await page.goto(BASE + '/users/login'); await login(page, 'vvuser4', pw);
  const post = () => ctx.request.post(BASE + '/users/createapikey', { data: 'ControlId=CreateApiKey', headers: { 'content-type': 'application/x-www-form-urlencoded' }, maxRedirects: 0 });
  const k4 = userApiKey('vvuser4');
  tenantDisableApi(true);
  let off;
  try { off = await post(); } finally { tenantDisableApi(false); }
  console.log('テナントの DisableApi=true での createapikey: HTTP', off.status(), '本文にキー様の値', /[0-9a-f]{128}/.test(await off.text()), 'キーが変わった', userApiKey('vvuser4') !== k4);
  const anon = await fetch(BASE + '/users/createapikey', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'ControlId=CreateApiKey', redirect: 'manual' });
  console.log('Cookie なしでの createapikey: HTTP', anon.status);
  await ctx.close();

  // C4 キー・Cookie・コードの漏えい確認（Trace ログ、OAuth の状態、画面）
  const logs = logsAll();
  const keys = ['vvuser2', 'vvuser5'].map(userApiKey).filter(Boolean);
  check('C4 Trace ログが取れている', /Executing|Route matched|trce:/.test(logs), `${logs.length} 文字`);
  check('C4 Trace ログに発行されたキーが 0 件', !keys.some(k => logs.includes(k)));
  check('C4 Trace ログに本体の本人確認・実行で渡した Cookie の値が 0 件', !/AspNetCore\.Cookies=[A-Za-z0-9_-]{20}/.test(logs));
  check('C4 OAuth の状態（SQLite）に発行されたキーが 0 件', !keys.some(stateHas));
  check('C4 監査が「方式 createapikey、UserId」だけの形で残る', (logs.match(/監査: API キーの発行を要求しました（方式 createapikey、UserId \d+）。/g) || []).length >= 2);
  const auditLines = logs.split('\n').filter(l => /監査/.test(l)).join('\n');
  check('C4 監査の行にログイン ID が無い', !/vvuser/.test(auditLines));
  console.log('監査の行:', auditLines.split('\n').map(l => l.trim()).join(' / '));

  await b.close();
  const ng = checks.filter(([, ok]) => !ok);
  console.log(`\n結果: ${checks.length - ng.length}/${checks.length} 成功`);
  process.exit(ng.length ? 1 : 0);
}

(async () => { if (mode === 'setup') { await setup(); } else { await flow(); } })().catch(e => { console.error('例外', e.message); process.exit(2); });
