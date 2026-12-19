// #214 IdP 連携（OIDC）の通し確認: Keycloak でログイン → ラッパーが Users と対応付け → 同意 → トークン → POST /mcp を、nginx の同一ホスト構成で通す。
// 使い方: [SUB=/wrapper] PLAYWRIGHT_CORE=<playwright-core のパス> node e2e.cjs <workdir> <flow|rotate|rules|bind|recent-off|recent-on>
//   前提: up.sh で環境を起動し、kc-setup.cjs setup と login-reuse/e2e.cjs setup（VV=vv214 BASE=http://localhost:18214）を実行済み。
//   flow:   正常・未登録・キー未発行・無効/ロック/API 禁止/期限切れ・再生・別ブラウザー・ログアウト受け口・秘密の混入がないこと
//   rotate: IdP の署名鍵のローテーション（追加・連続した取り直しの抑制・旧鍵の廃止）
//   rules:  許可・拒否リスト（up.sh を ACCESS_RULES_JSON 付きで起動し直してから）
//   bind:   完了の票の Cookie 結び付け（#330。戻りの要求への Cookie の付与・別のブラウザーの拒否）
//   recent-off: 認証の新しさ（#345）が無効（既定）のとき、Keycloak のセッションがあれば再認証されないこと
//   recent-on:  同、有効のとき（up.sh を OIDC_EXTRA_JSON=',"ForceReauthentication":true,"RequireRecentAuthentication":true' 付きで起動し直してから）、max_age=0 で再認証され、auth_time の検証を通ること
// 秘密は workdir の secrets.env から読む。画面・応答は要約だけを出力し、Cookie・キー・コード・トークンの値は出さない。
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const VV = 'vv214';
const workdir = path.resolve(process.argv[2] || '.');
const mode = process.argv[3] || 'flow';
const s = Object.fromEntries(fs.readFileSync(path.join(workdir, 'secrets.env'), 'utf8').split(/\r?\n/).filter(Boolean).map(l => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
const { chromium } = require(process.env.PLAYWRIGHT_CORE || path.join(workdir, 'browser/node_modules/playwright-core'));
const SUB = process.env.SUB === undefined ? '' : process.env.SUB;
const BASE = 'http://localhost:18214';
const ISSUER = BASE + SUB + '/';
const MCP = BASE + SUB + '/mcp';
const KC = 'http://localhost:18215';
const CALLBACK = 'http://localhost:18299/callback';
const FAILED = 'ログインを確認できませんでした';
const psql = q => execFileSync('docker', ['exec', VV + '-pg', 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'Implem.Pleasanter', '-At', '-c', q], { encoding: 'utf8', env: { ...process.env, MSYS_NO_PATHCONV: '1' } }).trim();
const T = '"Implem.Pleasanter"."Users"';
const checks = [];
const check = (name, ok, detail = '') => { checks.push([name, ok]); console.log(ok ? 'OK  ' : 'NG  ', name, detail); };
const sse = text => { const m = text.split('\n').find(l => l.startsWith('data:')); return JSON.parse((m || text).replace(/^data:\s*/, '')); };
const logs = () => execFileSync('docker', ['logs', VV + '-wrapper'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 1 << 28 }) + '';
const kcSetup = m => execFileSync('node', [path.join(__dirname, 'kc-setup.cjs'), workdir, m], { encoding: 'utf8' }).trim();

async function register() {
  const r = await fetch(BASE + SUB + '/connect/register', { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_name: 'vv214', redirect_uris: [CALLBACK], grant_types: ['authorization_code'], response_types: ['code'], token_endpoint_auth_method: 'none' }) });
  return (await r.json()).client_id;
}
function authUrl(clientId) {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const q = new URLSearchParams({ client_id: clientId, response_type: 'code', redirect_uri: CALLBACK, scope: 'mcp', state: 's214', code_challenge: challenge, code_challenge_method: 'S256', resource: MCP });
  return { url: BASE + SUB + '/connect/authorize?' + q, verifier };
}

// 認可 → Keycloak のログイン → ラッパーのコールバック → 完了。結果（同意画面に着いたか・画面の文言・IdP への要求・コールバック URL）を返す。
// ラッパーの OAuth の入口の制限（接続元ごとに 1 分 30 回）に当たらないよう、1 回の通しの間隔を空ける。
let lastRun = 0;
// hold: 完了の受け口（/account/oidc/complete）へ進ませず、その URL（票を含む）を heldUrl に控える（別のブラウザーへ渡す試験用）。
// askedCredentials: IdP が資格情報の入力を求めたか（IdP のセッションがあれば、再認証を求めない限り求められない）。
async function run(browser, clientId, username, { ctx: given, hold = false } = {}) {
  const wait = lastRun + 14000 - Date.now();
  if (wait > 0) { await new Promise(r => setTimeout(r, wait)); }
  lastRun = Date.now();
  const ctx = given || await browser.newContext();
  const page = await ctx.newPage();
  const seen = { idpRequest: null, callbackUrl: null, heldUrl: null, callbackTarget: null, askedCredentials: false };
  if (hold) {
    // 転送（リダイレクト）の 2 つ目以降の要求は route で捕まえられない。そこで、Keycloak の認証の応答（302）を受けて戻り先（コールバック）の URL を控え、
    // その URL をあとからブラウザーで開き直す。コールバックの応答（302）は Location を控えて、ブラウザーには無害な転送先を返す（Set-Cookie はそのまま渡す）。
    await page.route(/\/login-actions\/authenticate(\?|$)/, async route => {
      const res = await route.fetch({ maxRedirects: 0 });
      const loc = res.headers().location;
      if (res.status() === 302 && loc && loc.startsWith(ISSUER + 'account/oidc/callback')) {
        seen.callbackTarget = loc;
        const headers = { ...res.headers() };
        delete headers.location;
        await route.fulfill({ status: 200, headers, body: 'held' });
      } else {
        await route.fulfill({ response: res });
      }
    });
    await page.route(/\/account\/oidc\/callback(\?|$)/, async route => {
      const res = await route.fetch({ maxRedirects: 0 });
      seen.heldUrl = new URL(res.headers().location, ISSUER).href;
      await route.fulfill({ response: res, headers: { ...res.headers(), location: ISSUER + 'health/live' } });
    });
  }
  page.on('request', r => {
    const u = r.url();
    if (u.startsWith(KC + '/realms/vv214/protocol/openid-connect/auth')) { seen.idpRequest = new URL(u); }
    if (u.startsWith(ISSUER + 'account/oidc/callback')) { seen.callbackUrl = u; }
  });
  // ラッパーが IdP へ転送する応答（Location）から、IdP への認可要求を読む。
  page.on('response', r => {
    const loc = r.headers().location;
    if (loc && loc.startsWith(KC + '/realms/vv214/protocol/openid-connect/auth')) { seen.idpRequest = new URL(loc); }
  });
  const { url, verifier } = authUrl(clientId);
  await page.goto(url);
  if (page.url().startsWith(KC)) {
    seen.askedCredentials = true;
    // 再認証では、利用者名が入力済みで、入力欄がない形の画面になることがある。
    if (await page.locator('#username').count() > 0) { await page.locator('#username').fill(username); }
    await page.locator('#password').fill(s.KC_USER_PASSWORD);
    await page.locator('#kc-login').click().catch(() => { /* 中断した要求の結果は、下の確認で見る */ });
    await page.waitForLoadState('networkidle');
    if (hold && seen.callbackTarget) {
      await page.goto(seen.callbackTarget);
      await page.waitForLoadState('networkidle');
    }
  }
  const approve = await page.locator('button[value=approve]').count() === 1;
  const text = await page.locator('body').innerText().catch(() => '');
  return { page, ctx, approve, text, verifier, ...seen };
}
async function approveAndExchange(r, clientId) {
  let callback = null;
  await r.ctx.route(CALLBACK + '**', route => { callback = route.request().url(); route.fulfill({ status: 200, body: 'callback' }); });
  await r.page.locator('button[value=approve]').click();
  for (let i = 0; i < 40 && !callback; i++) { await r.page.waitForTimeout(250); }
  const code = callback && new URL(callback).searchParams.get('code');
  if (!code) { return null; }
  const tk = await fetch(BASE + SUB + '/connect/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: CALLBACK, client_id: clientId, code_verifier: r.verifier, resource: MCP }) });
  return { status: tk.status, json: await tk.json(), state: callback && new URL(callback).searchParams.get('state') };
}
async function mcp(token) {
  const res = await fetch(MCP, { method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: 'Bearer ' + token },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'vv214', version: '1' } } }) });
  const text = await res.text();
  let ok = false; try { ok = !!sse(text).result; } catch { /* 要約のみ */ }
  return { status: res.status, ok };
}
const failedPage = r => !r.approve && (r.text.includes(FAILED) || r.text.includes('Sign-in could not be confirmed'));

async function flow(b, clientId) {
  const usersBefore = psql(`SELECT count(*) FROM ${T}`);
  // F1 正常
  const r1 = await run(b, clientId, 'vvuser1');
  check('F1 Keycloak でログインし、ラッパーの同意画面に着く（ログイン ID を表示）', r1.approve && r1.text.includes('vvuser1'), r1.page.url().replace(/\?.*/, ''));
  // ブラウザーを介さず、ラッパーが IdP へ転送する Location を読む（認可要求 → 開始 → IdP への転送）。
  const probe = authUrl(clientId);
  const first = await fetch(probe.url, { redirect: 'manual' });
  const startUrl = new URL(first.headers.get('location'), BASE);
  const startResponse = await fetch(startUrl, { redirect: 'manual' });
  const toIdp = new URL(startResponse.headers.get('location'));
  const setCookies = startResponse.headers.getSetCookie();
  const q = toIdp.searchParams;
  check('F1 開始時の相関・nonce の Cookie は、Path がコールバックのパス（PathBase を含む）に限定され、HttpOnly・SameSite=Lax',
    setCookies.length >= 2 && setCookies.every(c => c.toLowerCase().includes(`path=${SUB}/account/oidc/callback`) && /httponly/i.test(c) && /samesite=lax/i.test(c) && /^(__Secure-)?McpBridge\.Oidc\./.test(c)),
    setCookies.map(c => c.split('=')[0].slice(0, 28) + ' ' + (/path=[^;]+/i.exec(c) || [''])[0]).join(' | '));
  check('F1 IdP への要求: 認可コード + PKCE（S256）・nonce・state・登録どおりの戻り先・scope', q.get('response_type') === 'code' && q.get('code_challenge_method') === 'S256' && !!q.get('code_challenge')
    && !!q.get('nonce') && !!q.get('state') && q.get('redirect_uri') === ISSUER + 'account/oidc/callback' && /openid/.test(q.get('scope') || '') && q.get('client_id') === 'vv214-wrapper', `redirect_uri=${q.get('redirect_uri')}`);
  const cookies = await r1.ctx.cookies();
  const corr = cookies.find(c => c.name.startsWith('McpBridge.Oidc.Corr'));
  check('F1 相関の Cookie: 開始時だけ作られ、使用後は削除（残らない）', !corr);
  check('F1 コールバックの URL は PathBase を含む公開 URL', !!r1.callbackUrl && r1.callbackUrl.startsWith(ISSUER + 'account/oidc/callback'), (r1.callbackUrl || '').replace(/\?.*/, ''));
  const replayCallback = r1.callbackUrl;
  const tokens = await approveAndExchange(r1, clientId);
  check('F1 同意後に戻り先へコードと state が届き、トークンを発行する（IdP のトークン・API キーを含まない）',
    !!tokens && tokens.status === 200 && tokens.state === 's214' && !/eyJhbGciOiJSUzI1NiIs|[0-9a-f]{128}/.test(JSON.stringify(tokens.json)), tokens ? Object.keys(tokens.json).join(',') : 'no code');
  const init = await mcp(tokens.json.access_token);
  check('F1 POST /mcp（initialize）が 200 で、MCP の結果が返る（API キーは通信ごとに Users から読む）', init.status === 200 && init.ok, String(init.status));
  const noToken = await fetch(MCP, { method: 'POST', headers: { authorization: 'Bearer invalid', 'content-type': 'application/json' }, body: '{}' });
  check('F1 不正なトークンは 401', noToken.status === 401, String(noToken.status));
  await r1.ctx.close();

  // F2 未登録（Keycloak にはいるが Users にない）
  const r2 = await run(b, clientId, 'vvunknown');
  check('F2 未登録の利用者は同意に進まず、理由を区別しない案内になる', failedPage(r2), r2.text.replace(/\s+/g, ' ').slice(0, 700));
  check('F2 利用者を作らない（Users の件数が変わらない）', psql(`SELECT count(*) FROM ${T}`) === usersBefore);
  await r2.ctx.close();

  // F3 API キー未発行
  const r3 = await run(b, clientId, 'vvuser2');
  check('F3 API キー未発行の利用者には発行の案内を出す（createapikey の確認画面は出ない。モード D 専用）', !r3.approve && r3.text.includes('API キーが未発行です') && !(await r3.page.content()).includes('createapikey'), r3.text.replace(/\s+/g, ' ').slice(0, 700));
  await r3.ctx.close();

  // F4 無効・ロック・API 禁止・期限切れ（Users の状態を毎回確認する）
  const orig = { settings: psql(`SELECT coalesce("UserSettings",'') FROM ${T} WHERE "LoginId"='vvuser1'`), limit: psql(`SELECT "LoginExpirationLimit" FROM ${T} WHERE "LoginId"='vvuser1'`) };
  const cases = [
    ['無効', `"Disabled"=true`, `"Disabled"=false`],
    ['ロックアウト', `"Lockout"=true`, `"Lockout"=false`],
    ['API 禁止（UserSettings の DisableApi）', `"UserSettings"='{"DisableApi":true}'`, orig.settings ? `"UserSettings"='${orig.settings.replace(/'/g, "''")}'` : `"UserSettings"=NULL`],
    ['利用期限切れ', `"LoginExpirationLimit"='2020-01-01'`, (orig.limit ? `"LoginExpirationLimit"='${orig.limit}'` : `"LoginExpirationLimit"=NULL`)]
  ];
  for (const [name, set, restore] of cases) {
    psql(`UPDATE ${T} SET ${set} WHERE "LoginId"='vvuser1'`);
    const r = await run(b, clientId, 'vvuser1');
    check(`F4 ${name}の利用者は同意に進めず、同じ案内になる`, failedPage(r), r.text.replace(/\s+/g, ' ').slice(0, 700));
    await r.ctx.close();
    psql(`UPDATE ${T} SET ${restore} WHERE "LoginId"='vvuser1'`);
  }
  const back = await run(b, clientId, 'vvuser1');
  check('F4 元に戻すと再びログインできる', back.approve);
  const callbackAgain = back.callbackUrl;
  // F5 再生: 使用済みのコールバックを同じブラウザーで再送
  const page2 = await back.ctx.newPage();
  await page2.goto(callbackAgain);
  const t5 = await page2.locator('body').innerText();
  check('F5 同じコールバックの再送（相関の Cookie は使用済み）は同意に進めない', (await page2.locator('button[value=approve]').count()) === 0, t5.slice(0, 60).replace(/\n/g, ' '));
  await back.ctx.close();
  // F6 別のブラウザー（Cookie なし）へコールバックを渡す
  const other = await b.newContext(); const page3 = await other.newPage();
  const resp = await page3.goto(replayCallback);
  check('F6 開始していない別のブラウザーへ渡したコールバックは拒否される', (await page3.locator('button[value=approve]').count()) === 0 && (resp ? resp.status() : 0) !== 200 || (await page3.locator('button[value=approve]').count()) === 0, `status ${resp && resp.status()}`);
  await other.close();
  // F7 IdP 起点のログアウト通知の受け口は使わない
  const so = await fetch(BASE + SUB + '/account/oidc/remote-signout?iss=x&sid=y');
  check('F7 IdP 起点のログアウト通知の受け口は 404', so.status === 404, String(so.status));
  const noCookie = await fetch(BASE + SUB + '/account/oidc/callback?code=abc&state=forged');
  check('F7 開始していない状態のコールバック（IdP 起点相当）は交換せず拒否される', noCookie.status !== 200 && noCookie.status < 500 || noCookie.status === 400, String(noCookie.status));

  // F8 秘密の混入
  const text = logs();
  const stateDir = path.join(workdir, 'wrapper/App_Data/Wrapper');
  let blob = '';
  const walk = d => { for (const f of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, f.name); if (f.isDirectory()) { walk(p); } else { try { blob += fs.readFileSync(p, 'latin1'); } catch { /* 読めないファイルは飛ばす */ } } } };
  if (fs.existsSync(stateDir)) { walk(stateDir); }
  const secrets = { 'クライアントシークレット': s.KC_CLIENT_SECRET, 'Keycloak の利用者のパスワード': s.KC_USER_PASSWORD, 'IdP の ID トークン': 'eyJhbGciOiJSUzI1NiIsInR5cCIgOiAiSldUIiwia2lkIiA6', 'メールアドレス': 'vvuser1@example.invalid' };
  for (const [label, value] of Object.entries(secrets)) {
    check(`F8 ${label}がログ・OAuth の状態に 0 件`, !text.includes(value) && !blob.includes(value));
  }
  check('F8 ログに経路・分類・数値の UserId・IdP の識別子が残る', /OIDC のログインを確認しました（IdP http:\/\/localhost:18215\/realms\/vv214、ID [^、]+、UserId \d+）/.test(text) && /OIDC のログインを拒否しました（IdP [^、]+、ID [^、]+、分類 /.test(text));
}

async function rotate(b, clientId) {
  const r0 = await run(b, clientId, 'vvuser1');
  check('R0 ローテーション前: ログインできる（署名鍵を取得して保持）', r0.approve); await r0.ctx.close();
  console.log('   ', kcSetup('rotate'));
  const r1 = await run(b, clientId, 'vvuser1');
  check('R1 IdP が新しい署名鍵で署名しても、未知の鍵 ID を見て取り直し、最初のログインから通る', r1.approve, r1.approve ? '' : r1.text.slice(0, 80).replace(/\n/g, ' ')); await r1.ctx.close();
  console.log('   ', kcSetup('rotate'));
  const r2 = await run(b, clientId, 'vvuser1');
  check('R2 直後にさらに鍵を入れ替えると、最小の間隔（1 分）の間は取り直さず拒否される（偽の鍵 ID による連打を防ぐ）', failedPage(r2), ''); await r2.ctx.close();
  console.log('    1 分以上待つ…');
  await new Promise(r => setTimeout(r, 65000));
  const r3 = await run(b, clientId, 'vvuser1');
  check('R3 間隔が過ぎたあとは取り直して通る', r3.approve, r3.approve ? '' : r3.text.slice(0, 80).replace(/\n/g, ' ')); await r3.ctx.close();
  console.log('   ', kcSetup('drop-old-keys'));
  const r4 = await run(b, clientId, 'vvuser1');
  check('R4 旧鍵を廃止したあとも、新しい鍵で通る', r4.approve); await r4.ctx.close();
}

// 完了の票の Cookie 結び付け（#330）。IdP から戻ったブラウザーに付いた Cookie が、完了の受け口の要求に付いて通ること、
// 開始していない別のブラウザー（Cookie なし・値の違う Cookie）では拒否され、その拒否が本人の完了を妨げないこと。
// HTTP の開発構成では、Cookie の SameSite は常に Lax（None は HTTPS のときだけ。SAML の ACS 用）。
async function bind(b, clientId) {
  const r = await run(b, clientId, 'vvuser1', { hold: true });
  const url = r.heldUrl;
  check('B1 IdP から戻ると、完了の受け口の要求は票の URL（requestTicket・ticket）を伴う', !!url && /[?&]requestTicket=/.test(url) && /[?&]ticket=/.test(url) && !r.approve);
  const cookie = (await r.ctx.cookies()).filter(c => c.name.includes('McpBridge.Bind.'));
  const life = cookie[0] ? cookie[0].expires - Date.now() / 1000 : 0;
  check('B1 戻りの応答で、完了の受け口のパス（PathBase を含む）に限った Cookie が付く（HttpOnly・SameSite=Lax・有効期間 2 分以内・値は 64 桁の 16 進）',
    cookie.length === 1 && cookie[0].path === SUB + '/account/oidc/complete' && cookie[0].httpOnly && cookie[0].sameSite === 'Lax' && life > 0 && life <= 125 && /^[0-9A-F]{64}$/.test(cookie[0].value),
    cookie[0] ? `McpBridge.Bind.… path=${cookie[0].path} sameSite=${cookie[0].sameSite} 残り${Math.round(life)}秒` : 'なし');
  const attempt = async ctx => {
    const p = await ctx.newPage();
    await p.goto(url);
    const ok = await p.locator('button[value=approve]').count() === 1;
    const text = await p.locator('body').innerText();
    return { page: p, approve: ok, failed: text.includes(FAILED) || text.includes('Sign-in could not be confirmed') };
  };
  const stranger = await b.newContext();
  const noCookie = await attempt(stranger);
  check('B2 開始していない別のブラウザー（Cookie なし）へ渡した完了の URL は、同意に進めず拒否される', !noCookie.approve && noCookie.failed);
  await stranger.addCookies([{ name: cookie[0].name, value: crypto.randomBytes(32).toString('hex').toUpperCase(), domain: 'localhost', path: cookie[0].path, httpOnly: true, sameSite: 'Lax' }]);
  const wrong = await attempt(stranger);
  check('B2 同じ名前で値の違う Cookie を持つ別のブラウザーも拒否される', !wrong.approve && wrong.failed);
  await stranger.close();
  // 拒否は使い捨ての印を消費しない: 本人のブラウザーは、そのあとでも完了できる。
  const own = await r.ctx.newPage();
  const [req] = await Promise.all([own.waitForRequest(/\/account\/oidc\/complete(\?|$)/), own.goto(url)]);
  const sentCookie = (await req.allHeaders()).cookie || '';
  check('B3 結び付けた本人のブラウザーでは、完了の要求に Cookie が付き、拒否のあとでも同意に進める（第三者に完了を妨げさせない）',
    /McpBridge\.Bind\./.test(sentCookie) && await own.locator('button[value=approve]').count() === 1);
  check('B3 完了のあと、Cookie は削除される', !(await r.ctx.cookies()).some(c => c.name.includes('McpBridge.Bind.')));
  const replay = await attempt(r.ctx);
  check('B3 使用済みの完了の URL の再送は、本人のブラウザーでも拒否される', !replay.approve && replay.failed);
  await r.ctx.close();
}

// 認証の新しさ（#345）。既に Keycloak のセッションがあるブラウザーで、続けて 2 回ログインする。
// 無効（既定）: 2 回目は資格情報を求められず、認可要求に max_age・prompt を付けない。
// 有効（Oidc:ForceReauthentication と RequireRecentAuthentication）: 2 回目も資格情報を求められ（max_age=0・prompt=login）、auth_time の検証を通ってログインが完了する。
async function recent(b, clientId, enabled) {
  const ctx = await b.newContext();
  const first = await run(b, clientId, 'vvuser1', { ctx });
  check(`${enabled ? 'N' : 'D'}1 1 回目は資格情報を入力して同意の画面に着く`, first.askedCredentials && first.approve);
  const second = await run(b, clientId, 'vvuser1', { ctx });
  const q = second.idpRequest ? second.idpRequest.searchParams : new URLSearchParams();
  if (enabled) {
    check('N2 Keycloak のセッションがあっても、IdP への要求に max_age=0・prompt=login が付く', q.get('max_age') === '0' && q.get('prompt') === 'login', `max_age=${q.get('max_age')} prompt=${q.get('prompt')}`);
    check('N2 Keycloak が資格情報の入力を再び求める（再認証）', second.askedCredentials);
    check('N2 再認証したあと、ID トークンの auth_time の検証を通り、同意の画面に着く', second.approve, second.approve ? '' : second.text.replace(/\s+/g, ' ').slice(0, 120));
    check('N3 ログに、検証済みのログインが残り、auth_time の拒否の分類（oidc_auth_time_）は残らない', /OIDC のログインを確認しました/.test(logs()) && !/oidc_auth_time_/.test(logs()));
  } else {
    check('D2 無効（既定）のとき、IdP への要求に max_age・prompt を付けない', !q.has('max_age') && !q.has('prompt'), `max_age=${q.get('max_age')} prompt=${q.get('prompt')}`);
    check('D2 Keycloak のセッションがあれば、資格情報を求められずに同意の画面に着く（再認証しない）', !second.askedCredentials && second.approve);
  }
  await ctx.close();
}

async function rules(b, clientId) {
  const r1 = await run(b, clientId, 'vvuser1');
  check('A1 拒否リストに入った利用者は同意の前で止まる（理由を区別しない案内）', !r1.approve && r1.text.includes('このアカウントはラッパーを利用できません'), ''); await r1.ctx.close();
  const text = logs();
  check('A1 ログに地点・モード・対象・分類・UserId が残る', /許可・拒否リストにより接続を拒否しました（地点 consent、モード Oidc、分類 [^、]+、UserId \d+/.test(text));
}

(async () => {
  const b = await require('../browser-launch.cjs').launch(chromium);
  const clientId = await register();
  await { flow, rotate, rules, bind, 'recent-off': (b, c) => recent(b, c, false), 'recent-on': (b, c) => recent(b, c, true) }[mode](b, clientId);
  await b.close();
  const ng = checks.filter(c => !c[1]);
  console.log(`\n${checks.length - ng.length}/${checks.length} 成功`);
  process.exit(ng.length ? 1 : 0);
})().catch(e => { console.error(e); process.exit(2); });
