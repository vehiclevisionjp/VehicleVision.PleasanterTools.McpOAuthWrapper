// #255 SAML 連携の通し確認: Keycloak（SAML）でログイン → ラッパーが ACS で検証し Users と対応付け → 同意 → トークン → POST /mcp を、nginx の同一ホスト構成で通す。
// 使い方: [SUB=/wrapper] PLAYWRIGHT_CORE=<playwright-core のパス> node e2e.cjs <workdir> <flow|rotate|unsigned>
//   前提: up.sh で環境を起動し、kc-setup.cjs setup と login-reuse/e2e.cjs setup（VV=vv255 BASE=http://localhost:18255）を実行済み。
//   flow:     正常・未登録・キー未発行・無効/ロック/API 禁止/期限切れ・応答の再生・別ブラウザー・IdP 起点相当・SP メタデータ・秘密の混入がないこと
//   rotate:   IdP の署名鍵のローテーション（メタデータ取得モードのとき。up.sh を SAML_EXTRA_JSON=',"MinimumRefreshMinutes":1' 付きで起動する）
//   unsigned: アサーションの署名を外した応答を拒否すること（終了時に署名を戻す）
// 秘密は workdir の secrets.env から読む。画面・応答は要約だけを出力し、Cookie・キー・コード・トークン・SAML 応答の値は出さない。
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const VV = 'vv255';
const workdir = path.resolve(process.argv[2] || '.');
const mode = process.argv[3] || 'flow';
const s = Object.fromEntries(fs.readFileSync(path.join(workdir, 'secrets.env'), 'utf8').split(/\r?\n/).filter(Boolean).map(l => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
const { chromium } = require(process.env.PLAYWRIGHT_CORE || path.join(workdir, 'browser/node_modules/playwright-core'));
const SUB = process.env.SUB === undefined ? '' : process.env.SUB;
const BASE = 'http://localhost:18255';
const ISSUER = BASE + SUB + '/';
const MCP = BASE + SUB + '/mcp';
const KC = 'http://localhost:18256';
const IDP = KC + '/realms/vv255/protocol/saml';
const ACS = ISSUER + 'account/saml/acs';
const CALLBACK = 'http://localhost:18299/callback';
const FAILED = 'ログインを確認できませんでした';
const psql = q => execFileSync('docker', ['exec', VV + '-pg', 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'Implem.Pleasanter', '-At', '-c', q], { encoding: 'utf8', env: { ...process.env, MSYS_NO_PATHCONV: '1' } }).trim();
const T = '"Implem.Pleasanter"."Users"';
const checks = [];
const check = (name, ok, detail = '') => { checks.push([name, ok]); console.log(ok ? 'OK  ' : 'NG  ', name, detail); };
const sse = text => { const m = text.split('\n').find(l => l.startsWith('data:')); return JSON.parse((m || text).replace(/^data:\s*/, '')); };
const logs = () => execFileSync('docker', ['logs', VV + '-wrapper'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 1 << 28 }) + '';
const kcSetup = (...a) => execFileSync('node', [path.join(__dirname, 'kc-setup.cjs'), workdir, ...a], { encoding: 'utf8' }).trim();

async function register() {
  const r = await fetch(BASE + SUB + '/connect/register', { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_name: VV, redirect_uris: [CALLBACK], grant_types: ['authorization_code'], response_types: ['code'], token_endpoint_auth_method: 'none' }) });
  return (await r.json()).client_id;
}
function authUrl(clientId) {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const q = new URLSearchParams({ client_id: clientId, response_type: 'code', redirect_uri: CALLBACK, scope: 'mcp', state: 's255', code_challenge: challenge, code_challenge_method: 'S256', resource: MCP });
  return { url: BASE + SUB + '/connect/authorize?' + q, verifier };
}

// 認可 → Keycloak のログイン → ACS（POST）→ 完了。結果（同意画面に着いたか・画面の文言・IdP への要求・ACS への POST）を返す。
// ラッパーの OAuth の入口の制限（接続元ごとに 1 分 30 回）に当たらないよう、1 回の通しの間隔を空ける。
let lastRun = 0;
async function run(browser, clientId, username, { ctx: given } = {}) {
  const wait = lastRun + 14000 - Date.now();
  if (wait > 0) { await new Promise(r => setTimeout(r, wait)); }
  lastRun = Date.now();
  const ctx = given || await browser.newContext();
  const page = await ctx.newPage();
  const seen = { idpRequest: null, acsPost: null, acsStatus: null };
  page.on('response', r => {
    const loc = r.headers().location;
    if (loc && loc.startsWith(IDP + '?')) { seen.idpRequest = new URL(loc); }
  });
  page.on('request', r => {
    if (r.method() === 'POST' && r.url() === ACS) { seen.acsPost = r.postData(); }
  });
  const { url, verifier } = authUrl(clientId);
  await page.goto(url);
  if (page.url().startsWith(KC)) {
    await page.locator('#username').fill(username);
    await page.locator('#password').fill(s.KC_USER_PASSWORD);
    await page.locator('#kc-login').click();
    await page.waitForLoadState('networkidle');
  }
  const approve = await page.locator('button[value=approve]').count() === 1;
  const text = await page.locator('body').innerText();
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
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: VV, version: '1' } } }) });
  const text = await res.text();
  let ok = false; try { ok = !!sse(text).result; } catch { /* 要約のみ */ }
  return { status: res.status, ok };
}
const failedPage = r => !r.approve && (r.text.includes(FAILED) || r.text.includes('Unable to confirm your sign-in'));
const postAcs = (form, cookie) => fetch(ACS, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded', ...(cookie ? { cookie } : {}) }, body: form });

async function flow(b, clientId) {
  const usersBefore = psql(`SELECT count(*) FROM ${T}`);
  // F1 正常
  const r1 = await run(b, clientId, 'vvuser1');
  check('F1 Keycloak（SAML）でログインし、ラッパーの同意画面に着く（ログイン ID を表示）', r1.approve && r1.text.includes('vvuser1'), r1.page.url().replace(/\?.*/, ''));
  // ブラウザーを介さず、ラッパーが IdP へ転送する Location と開始の Cookie を読む。
  const probe = authUrl(clientId);
  const first = await fetch(probe.url, { redirect: 'manual' });
  const startUrl = new URL(first.headers.get('location'), BASE);
  const startResponse = await fetch(startUrl, { redirect: 'manual' });
  const toIdp = new URL(startResponse.headers.get('location'));
  const setCookies = startResponse.headers.getSetCookie();
  check('F1 開始の Cookie は、Path が ACS のパス（PathBase を含む）に限定され、HttpOnly・SameSite（HTTP の開発では Lax）・名前は McpBridge.Saml',
    setCookies.length === 1 && setCookies.every(c => c.toLowerCase().includes(`path=${SUB}/account/saml/acs`) && /httponly/i.test(c) && /samesite=lax/i.test(c) && /^(__Secure-)?McpBridge\.Saml=/.test(c)),
    setCookies.map(c => c.split('=')[0] + ' ' + (/path=[^;]+/i.exec(c) || [''])[0] + ' ' + (/samesite=\w+/i.exec(c) || [''])[0]).join(' | '));
  let req = '';
  try { req = zlib.inflateRawSync(Buffer.from(toIdp.searchParams.get('SAMLRequest'), 'base64')).toString('utf8'); } catch { /* 下の確認で失敗にする */ }
  check('F1 IdP への要求: Redirect バインディングの AuthnRequest。Issuer（SP の EntityID）・ACS の URL・ID を含み、RelayState がある',
    toIdp.origin + toIdp.pathname === IDP && req.includes(`${ISSUER}account/saml/metadata`) && req.includes(`AssertionConsumerServiceURL="${ACS}"`) && /ID="_?[\w-]+"/.test(req) && !!toIdp.searchParams.get('RelayState'),
    `${toIdp.pathname} RelayState=${toIdp.searchParams.get('RelayState') ? 'あり' : 'なし'}`);
  check('F1 ACS へブラウザーが SAMLResponse を POST した（HTTP-POST バインディング）', !!r1.acsPost && /(^|&)SAMLResponse=/.test(r1.acsPost));
  const cookies = await r1.ctx.cookies();
  check('F1 開始の Cookie は ACS の処理後に削除（残らない）', !cookies.some(c => c.name.includes('McpBridge.Saml')));
  const replayBody = r1.acsPost;
  const tokens = await approveAndExchange(r1, clientId);
  check('F1 同意後に戻り先へコードと state が届き、トークンを発行する（IdP の応答・API キーを含まない）',
    !!tokens && tokens.status === 200 && tokens.state === 's255' && !/PHNhbWw|[0-9a-f]{128}/.test(JSON.stringify(tokens.json)), tokens ? Object.keys(tokens.json).join(',') : 'no code');
  const init = await mcp(tokens.json.access_token);
  check('F1 POST /mcp（initialize）が 200 で、MCP の結果が返る（API キーは通信ごとに Users から読む）', init.status === 200 && init.ok, String(init.status));
  const noToken = await fetch(MCP, { method: 'POST', headers: { authorization: 'Bearer invalid', 'content-type': 'application/json' }, body: '{}' });
  check('F1 不正なトークンは 401', noToken.status === 401, String(noToken.status));
  // F5 再生: 使用済みの SAMLResponse を、開始の Cookie ごと取り直して再送（同じ ID の応答はもう受けない）
  const rp = await fetch(startUrl, { redirect: 'manual' });
  const rpCookie = rp.headers.getSetCookie().map(c => c.split(';')[0]).join('; ');
  const replay = await postAcs(replayBody, rpCookie);
  const replayPage = replay.status >= 300 && replay.status < 400 ? await (await fetch(new URL(replay.headers.get('location'), BASE), { redirect: 'manual' })).text() : await replay.text();
  check('F5 使用済み（別の要求の ID）の SAMLResponse の再送は、同意に進めない', !replayPage.includes('value="approve"'), `status ${replay.status}`);
  await r1.ctx.close();

  // F2 未登録（Keycloak にはいるが Users にない）
  const r2 = await run(b, clientId, 'vvunknown');
  check('F2 未登録の利用者は同意に進まず、理由を区別しない案内になる', failedPage(r2), r2.text.split('\n').find(l => l.includes(FAILED)) || r2.text.slice(0, 80));
  check('F2 利用者を作らない（Users の件数が変わらない）', psql(`SELECT count(*) FROM ${T}`) === usersBefore);
  await r2.ctx.close();

  // F3 API キー未発行
  const r3 = await run(b, clientId, 'vvuser2');
  check('F3 API キー未発行の利用者には発行の案内を出す（createapikey の確認画面は出ない）', !r3.approve && r3.text.includes('API キーが未発行です') && !(await r3.page.content()).includes('createapikey'), '');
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
    check(`F4 ${name}の利用者は同意に進めず、同じ案内になる`, failedPage(r), '');
    await r.ctx.close();
    psql(`UPDATE ${T} SET ${restore} WHERE "LoginId"='vvuser1'`);
  }
  const back = await run(b, clientId, 'vvuser1');
  check('F4 元に戻すと再びログインできる', back.approve);
  // F6 別のブラウザー（開始の Cookie なし）へ、有効な応答を渡す
  const o = await fetch(ACS, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: back.acsPost });
  const oLoc = o.headers.get('location');
  const oPage = oLoc ? await (await fetch(new URL(oLoc, BASE), { redirect: 'manual' })).text() : await o.text();
  check('F6 開始していない別のブラウザー（Cookie なし）へ渡した応答は、同意に進めない（IdP 起点・横取りした応答の送り込みを防ぐ）', !oPage.includes('value="approve"'), `status ${o.status}`);
  await back.ctx.close();
  const noBody = await fetch(ACS, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'SAMLResponse=AAAA' });
  check('F6 不正な SAMLResponse は 5xx にならず拒否される', noBody.status < 500, String(noBody.status));
  const getAcs = await fetch(ACS);
  check('F6 ACS への GET は受け付けない', getAcs.status === 404 || getAcs.status === 405, String(getAcs.status));

  // F7 SP メタデータ
  const md = await fetch(ISSUER + 'account/saml/metadata');
  const mdText = await md.text();
  check('F7 SP メタデータが公開 URL（PathBase を含む）で取得できる（EntityID・ACS の URL・WantAssertionsSigned）', md.status === 200 && /samlmetadata|xml/.test(md.headers.get('content-type') || '')
    && mdText.includes(`entityID="${ISSUER}account/saml/metadata"`) && mdText.includes(`Location="${ACS}"`) && mdText.includes('WantAssertionsSigned="true"'), `${md.status} ${md.headers.get('content-type')}`);

  // F8 秘密の混入
  const text = logs();
  const stateDir = path.join(workdir, 'wrapper/App_Data/Wrapper');
  let blob = '';
  const walk = d => { for (const f of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, f.name); if (f.isDirectory()) { walk(p); } else { try { blob += fs.readFileSync(p, 'latin1'); } catch { /* 読めないファイルは飛ばす */ } } } };
  if (fs.existsSync(stateDir)) { walk(stateDir); }
  const secrets = { 'Keycloak の利用者のパスワード': s.KC_USER_PASSWORD, 'SAMLResponse の本文': (replayBody || '').slice(0, 200).replace(/^SAMLResponse=/, '').slice(0, 60), 'メールアドレス': 'vvuser1@example.invalid' };
  for (const [label, value] of Object.entries(secrets)) {
    check(`F8 ${label}がログ・OAuth の状態に 0 件`, !!value && !text.includes(value) && !blob.includes(value));
  }
  check('F8 ログに経路・分類・数値の UserId が残る', /SAML のログインを確認しました（UserId \d+）/.test(text) && /SAML のログインを拒否しました（ID [^、]+、分類 /.test(text));
}

async function rotate(b, clientId) {
  const r0 = await run(b, clientId, 'vvuser1');
  check('R0 ローテーション前: ログインできる（署名鍵を取得して保持）', r0.approve); await r0.ctx.close();
  // 直前の取得から最小の間隔（MinimumRefreshMinutes=1）を空けてから入れ替える（そうしないと取り直しが抑制される。R2 で確認する挙動）。
  console.log('    最小の間隔の分だけ待つ…');
  await new Promise(r => setTimeout(r, 65000));
  console.log('   ', kcSetup('rotate'));
  const r1 = await run(b, clientId, 'vvuser1');
  check('R1 IdP が新しい署名鍵で署名しても、署名の失敗から 1 回だけメタデータを取り直し、最初のログインから通る', r1.approve, r1.approve ? '' : r1.text.slice(0, 80).replace(/\n/g, ' ')); await r1.ctx.close();
  console.log('   ', kcSetup('rotate'));
  const r2 = await run(b, clientId, 'vvuser1');
  check('R2 直後にさらに鍵を入れ替えると、最小の間隔（MinimumRefreshMinutes）の間は取り直さず拒否される（偽の署名による連打を防ぐ）', failedPage(r2), ''); await r2.ctx.close();
  console.log('    1 分以上待つ…');
  await new Promise(r => setTimeout(r, 65000));
  const r3 = await run(b, clientId, 'vvuser1');
  check('R3 間隔が過ぎたあとは取り直して通る', r3.approve, r3.approve ? '' : r3.text.slice(0, 80).replace(/\n/g, ' ')); await r3.ctx.close();
  console.log('   ', kcSetup('drop-old-keys'));
  const r4 = await run(b, clientId, 'vvuser1');
  check('R4 旧鍵を廃止したあとも、新しい鍵で通る', r4.approve); await r4.ctx.close();
}

async function unsigned(b, clientId) {
  console.log('   ', kcSetup('assertion-signature', 'off'));
  try {
    const r = await run(b, clientId, 'vvuser1');
    check('U1 アサーションに署名がない応答（レスポンスだけ署名）は、同意に進めず拒否される（署名の黙認をしない）', failedPage(r), r.text.slice(0, 60).replace(/\n/g, ' '));
    await r.ctx.close();
  } finally {
    console.log('   ', kcSetup('assertion-signature', 'on'));
  }
  const back = await run(b, clientId, 'vvuser1');
  check('U2 署名を戻すと再びログインできる', back.approve); await back.ctx.close();
  check('U3 ログに拒否の分類が残り、応答の本文は残らない', /SAML のログインを拒否しました（ID [^、]+、分類 /.test(logs()));
}

(async () => {
  const b = await chromium.launch(require('../browser-launch.cjs').launchOptions());
  const clientId = await register();
  await { flow, rotate, unsigned }[mode](b, clientId);
  await b.close();
  const ng = checks.filter(c => !c[1]);
  console.log(`\n${checks.length - ng.length}/${checks.length} 成功`);
  process.exit(ng.length ? 1 : 0);
})().catch(e => { console.error(e); process.exit(2); });
