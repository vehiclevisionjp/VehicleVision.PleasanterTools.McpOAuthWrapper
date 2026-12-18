// #220 通し確認: ラッパーをサブパス（/wrapper/）に置いた同一ホストの構成で、メタデータの URL の解決（クライアントがパス挿入形式で辿る）と、
// API キーモード・Pleasanter ログイン再利用モードの、ログイン → 同意 → トークン → POST /mcp（initialize）を通す。
// 使い方: VV=vv220 BASE=http://localhost:18220 [SUB=/wrapper|空] [MCP_PATH=/mcp] [EXPECT_SSE=true|false] PLAYWRIGHT_CORE=<playwright-core のパス> node e2e-subpath.cjs <workdir>
// 前提: e2e.cjs の setup を同じ環境で実行済み（vvuser1 が API キーを持つ）。LoginModes に ApiKey と PleasanterSession の両方を設定する。
// 画面・応答は要約だけを出力し、Cookie・キー・コードの値は出さない。
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const VV = process.env.VV || 'vv220';
const workdir = path.resolve(process.argv[2] || '.');
const secrets = Object.fromEntries(fs.readFileSync(path.join(workdir, 'secrets.env'), 'utf8').split(/\r?\n/).filter(Boolean).map(l => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
const { chromium } = require(process.env.PLAYWRIGHT_CORE || path.join(workdir, 'browser/node_modules/playwright-core'));
const BASE = process.env.BASE || 'http://localhost:18220';
const SUB = process.env.SUB === undefined ? '/wrapper' : process.env.SUB; // 空ならルート配置
const MCP = process.env.MCP_PATH || '/mcp'; // 公開 MCP のパス（SUB からの相対）
const EXPECT_SSE = process.env.EXPECT_SSE;
const CALLBACK = 'http://localhost:18299/callback';
const psql = q => execFileSync('docker', ['exec', VV + '-pg', 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'Implem.Pleasanter', '-At', '-c', q], { encoding: 'utf8', env: { ...process.env, MSYS_NO_PATHCONV: '1' } }).trim();
const checks = [];
const check = (name, ok, detail = '') => { checks.push([name, ok]); console.log(ok ? 'OK  ' : 'NG  ', name, detail); };
const sse = text => { const m = text.split('\n').find(l => l.startsWith('data:')); return JSON.parse((m || text).replace(/^data:\s*/, '')); };

async function login(page, loginId, password) {
  await page.locator('#Users_LoginId').fill(loginId);
  await page.locator('#Users_Password').fill(password);
  await page.locator('[data-action="Authenticate"]').click();
  await page.waitForLoadState('networkidle');
}

async function exchangeAndCall(meta, clientId, resource, code, verifier, label) {
  const tk = await fetch(meta.token_endpoint, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: CALLBACK, client_id: clientId, code_verifier: verifier, resource }) });
  const tj = await tk.json();
  check(`${label} トークンを発行し、API キー・Cookie を含まない`, tk.status === 200 && !!tj.access_token && !/[0-9a-f]{128}/.test(JSON.stringify(tj)), `${tk.status} ${Object.keys(tj).join(',')}`);
  const res = await fetch(resource, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: 'Bearer ' + tj.access_token },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'vv220', version: '1' } } }) });
  const text = await res.text();
  let ok = false; try { ok = !!sse(text).result; } catch { /* 要約のみ */ }
  check(`${label} POST ${new URL(resource).pathname}（initialize）が 200 で、MCP の結果が返る`, res.status === 200 && ok, `${res.status} ${res.headers.get('content-type')}`);
  if (EXPECT_SSE !== undefined) {
    const type = EXPECT_SSE === 'true' ? 'text/event-stream' : 'application/json';
    check(`${label} initialize の応答形式`, res.headers.get('content-type')?.split(';')[0] === type, type);
    const headers = {
      'content-type': 'application/json', accept: 'application/json, text/event-stream',
      authorization: 'Bearer ' + tj.access_token, 'mcp-protocol-version': '2025-06-18',
    };
    const session = res.headers.get('mcp-session-id');
    if (session) { headers['mcp-session-id'] = session; }
    const notified = await fetch(resource, { method: 'POST', headers,
      body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) });
    check(`${label} 初期化通知は本文なしの 202`, notified.status === 202 && (await notified.text()) === '', String(notified.status));
    const tools = await fetch(resource, { method: 'POST', headers,
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }) });
    const list = sse(await tools.text());
    check(`${label} tools/list の結果と応答形式`, tools.status === 200 && tools.headers.get('content-type')?.split(';')[0] === type
      && list.id === 2 && list.result?.tools?.length > 0, `${tools.status} ${tools.headers.get('content-type')}`);
    const tool = await fetch(resource, { method: 'POST', headers, body: JSON.stringify({
      jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'GetSiteTemplates', arguments: {} },
    }) });
    const call = sse(await tool.text());
    check(`${label} 読み取り用の GetSiteTemplates が成功`, tool.status === 200 && tool.headers.get('content-type')?.split(';')[0] === type
      && call.id === 3 && !call.result?.isError && call.result?.content?.length > 0, `${tool.status} ${tool.headers.get('content-type')}`);
    if (EXPECT_SSE === 'false') {
      const get = await fetch(resource, { headers });
      check(`${label} JSON モードで GET は 405`, get.status === 405, String(get.status));
    }
  }
  if (MCP !== '/mcp' || SUB !== '') {
    // 旧パス（既定の /mcp）: サブパス構成ではラッパーが 404 にする。ルート配置では Pleasanter へ届き、ラッパーのトークンは受け付けられない。
    const legacy = await fetch(BASE + SUB + '/mcp', { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: 'Bearer ' + tj.access_token }, body: '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' });
    const expectOk = SUB === '' ? legacy.status !== 200 : legacy.status === 404;
    if (MCP !== '/mcp') { check(`${label} 旧パス ${SUB}/mcp はラッパーのトークンで 200 にならない（${SUB === '' ? 'Pleasanter 側' : 'ラッパーは 404'}）`, expectOk, String(legacy.status)); }
  }
}

async function authorizeUrl(meta, clientId, resource) {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const q = new URLSearchParams({ client_id: clientId, response_type: 'code', redirect_uri: CALLBACK, scope: 'mcp', state: 's220', code_challenge: challenge, code_challenge_method: 'S256', resource });
  return { url: meta.authorization_endpoint + '?' + q, verifier };
}

async function main() {
  // クライアントがメタデータを辿る（MCP の認可の仕様の順序）。
  const noToken = await fetch(BASE + SUB + MCP, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
  const challenge = noToken.headers.get('www-authenticate') || '';
  const rm = /resource_metadata="([^"]+)"/.exec(challenge)?.[1];
  check('D1 認証なしの POST は 401 で、resource_metadata がサブパス内のメタデータを指す', noToken.status === 401 && rm === BASE + SUB + '/.well-known/oauth-protected-resource', `${noToken.status} ${rm}`);
  const prm = await (await fetch(rm)).json();
  const resource = prm.resource;
  check('D2 保護されたリソースのメタデータ（resource_metadata の URL）の resource がサブパスを含む', resource === BASE + SUB + MCP && prm.authorization_servers[0] === BASE + SUB + '/', `${resource} ${prm.authorization_servers}`);
  const prmInsert = await fetch(BASE + '/.well-known/oauth-protected-resource' + SUB + MCP);
  check('D3 RFC 9728 のパス挿入形式（ルートの /.well-known/oauth-protected-resource/<リソースのパス>）でも同じメタデータが取れる', prmInsert.status === 200 && (await prmInsert.json()).resource === resource, String(prmInsert.status));
  const issuer = prm.authorization_servers[0];
  const urls = [BASE + '/.well-known/oauth-authorization-server' + SUB, BASE + '/.well-known/openid-configuration' + SUB, BASE + SUB + '/.well-known/openid-configuration'];
  let meta = null; const results = [];
  for (const u of urls) {
    const r = await fetch(u); const j = r.status === 200 ? await r.json() : null; results.push(r.status);
    if (j) { meta = meta || j; if (j.issuer !== issuer || j.authorization_endpoint !== issuer + 'connect/authorize' || j.token_endpoint !== issuer + 'connect/token') { meta = { bad: u }; } }
  }
  check('D4 認可サーバーのメタデータ（RFC 8414 のパス挿入、OIDC のパス挿入、サブパスの後ろへの付加）の 3 形式がすべて取れ、エンドポイントがサブパスを含む', results.every(x => x === 200) && meta && !meta.bad, results.join(','));
  const rootNoPath = await fetch(BASE + '/.well-known/oauth-protected-resource');
  console.log('参考: ルートの /.well-known/oauth-protected-resource（サブパスなし）は Pleasanter 側。status', rootNoPath.status);
  const reg = await (await fetch(meta.registration_endpoint, { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_name: 'vv220', redirect_uris: [CALLBACK], grant_types: ['authorization_code'], response_types: ['code'], token_endpoint_auth_method: 'none' }) })).json();
  const clientId = reg.client_id;
  check('D5 動的登録のエンドポイントがサブパス内で動く', !!clientId, meta.registration_endpoint);

  const b = await chromium.launch(require('../browser-launch.cjs').launchOptions());

  // モード D（PleasanterSession）
  let ctx = await b.newContext(); let page = await ctx.newPage();
  let callback = null; await ctx.route(CALLBACK + '**', route => { callback = route.request().url(); route.fulfill({ status: 200, body: 'callback' }); });
  const assets = []; page.on('response', r => { if (r.url().includes('/account/assets/')) { assets.push(r.status() + ' ' + new URL(r.url()).pathname); } });
  let a = await authorizeUrl(meta, clientId, resource);
  await page.goto(a.url); await page.waitForLoadState('networkidle');
  check('M1 認可画面（両モード）に API キーの入力と「Pleasanter でログイン」が並び、静的ファイルがサブパスから 200', await page.locator('input[name=apiKey]').count() === 1 && await page.locator('form[method=get] button').count() === 1 && assets.length >= 4 && assets.every(x => x.startsWith('200 ' + SUB + '/account/assets/')), `${assets.length} 件`);
  const font = await page.evaluate(() => getComputedStyle(document.body).fontFamily);
  check('M2 スタイルが適用されている（Zen 系のフォント）', /Zen/.test(font));
  await page.locator('form[method=get] button').click(); await page.waitForLoadState('networkidle');
  const loginUrl = page.url();
  check('M3 未ログインは Pleasanter のログイン画面（ルート）へ転送され、戻り先がサブパスのパス', loginUrl.startsWith(BASE + '/users/login') && new RegExp('ReturnUrl=' + encodeURIComponent(SUB + '/account/pleasanter').replace(/%2F/g, '%2F'), 'i').test(loginUrl), loginUrl.replace(/requestTicket(=|%3D)[^&]*/i, 'requestTicket=…').slice(0, 130));
  await login(page, 'vvuser1', secrets.USER1_PASSWORD);
  await page.waitForURL(u => u.pathname.startsWith(SUB + '/account/pleasanter'), { timeout: 15000 }).catch(() => {});
  check('M4 ログイン後にサブパスの同意画面へ戻る', page.url().startsWith(BASE + SUB + '/account/pleasanter') && await page.locator('button[value=approve]').count() === 1, page.url().replace(/requestTicket=[^&]*/, 'requestTicket=…').slice(0, 100));
  const cookies = await ctx.cookies();
  const csrf = cookies.find(c => /McpBridge\.Antiforgery/.test(c.name));
  check('M5 CSRF 用 Cookie の Path がサブパスに限定されている', csrf && csrf.path === (SUB || '/'), csrf ? csrf.path : 'なし');
  await page.locator('button[value=approve]').click(); await page.waitForTimeout(2500);
  const code = callback && new URL(callback).searchParams.get('code');
  const approvalLeft = (await ctx.cookies()).filter(c => /Approval/.test(c.name) && c.path !== (SUB || '/')).length === 0;
  check('M6 同意後に戻り先へコードと state が届き、承認の Cookie はサブパスに限定されている', !!code && new URL(callback).searchParams.get('state') === 's220' && approvalLeft);
  await exchangeAndCall(meta, clientId, resource, code, a.verifier, 'M7 モード D:');
  if (EXPECT_SSE !== undefined) {
    const reuse = await authorizeUrl(meta, clientId, resource);
    await page.goto(reuse.url);
    await page.locator('form[method=get] button').click();
    check('M8 Pleasanter にログイン済みならパスワード入力画面を経ずに同意画面へ進む',
      page.url().startsWith(BASE + SUB + '/account/pleasanter') && await page.locator('button[value=approve]').count() === 1);
  }
  await ctx.close();

  // API キーモード
  ctx = await b.newContext(); page = await ctx.newPage(); callback = null;
  await ctx.route(CALLBACK + '**', route => { callback = route.request().url(); route.fulfill({ status: 200, body: 'callback' }); });
  a = await authorizeUrl(meta, clientId, resource);
  await page.goto(a.url); await page.waitForLoadState('networkidle');
  await page.locator('input[name=apiKey]').fill(psql(`SELECT "ApiKey" FROM "Implem.Pleasanter"."Users" WHERE "LoginId"='vvuser1'`));
  await page.locator('button[value=login]').click(); await page.waitForLoadState('networkidle');
  check('K1 API キーのログインから、サブパスの同意画面へ進む', await page.locator('button[value=approve]').count() === 1 && page.url().startsWith(BASE + SUB + '/account/login'), page.url().slice(0, 70));
  await page.locator('button[value=approve]').click(); await page.waitForTimeout(2500);
  const code2 = callback && new URL(callback).searchParams.get('code');
  check('K2 同意後に戻り先へコードと state が届く', !!code2 && new URL(callback).searchParams.get('state') === 's220');
  await exchangeAndCall(meta, clientId, resource, code2, a.verifier, 'K3 API キーモード:');
  await ctx.close();

  // Pleasanter（ルート）は影響を受けない
  const pl = await fetch(BASE + '/users/login');
  const plCss = await fetch(BASE + '/assets/css/style.min.css');
  const plMcp = await fetch(BASE + '/mcp', { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'x-api-key': psql(`SELECT "ApiKey" FROM "Implem.Pleasanter"."Users" WHERE "LoginId"='vvuser1'`) }, body: '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"vv220","version":"1"}}}' });
  // Pleasanter 標準の /mcp はラッパーの公開パスと重ならず、Pleasanter へ届く（API キーでの直接接続は Pleasanter の標準機能）。
  check('P1 ルートの Pleasanter（ログイン・/assets/）が動き、Pleasanter 標準の /mcp は Pleasanter へ届く（ラッパーの公開パスと重ならない）', pl.status === 200 && plCss.status === 200 && plMcp.status === 200, `${pl.status} ${plCss.status} /mcp=${plMcp.status}`);
  await b.close();
  const ng = checks.filter(([, ok]) => !ok);
  console.log(`\n結果: ${checks.length - ng.length}/${checks.length} 成功`);
  process.exit(ng.length ? 1 : 0);
}
main().catch(e => { console.error('例外', e.message); process.exit(2); });
