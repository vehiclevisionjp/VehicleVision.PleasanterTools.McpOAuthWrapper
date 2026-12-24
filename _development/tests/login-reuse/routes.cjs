// #415 ログイン再利用モードで、Pleasanter の TOTP・LDAP・SAML のログインを経て、同意 → トークン → POST /mcp まで通す。
// 使い方: PLAYWRIGHT_CORE=<playwright-core のパス> BASE=<公開 URL> VV=<接頭辞> node routes.cjs <workdir> <totp|ldap|saml>
//   環境は routes.sh が用意する。秘密は workdir の secrets.env・routes.env から読み、出力しない。
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const VV = process.env.VV || 'vv415';
const BASE = process.env.BASE;
const workdir = path.resolve(process.argv[2]);
const route = process.argv[3];
const readEnv = f => Object.fromEntries(fs.readFileSync(path.join(workdir, f), 'utf8').split(/\r?\n/).filter(Boolean).map(l => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
const secrets = { ...readEnv('secrets.env'), ...readEnv('routes.env') };
const { chromium } = require(process.env.PLAYWRIGHT_CORE);
const CALLBACK = 'http://localhost:18299/callback';
const psql = q => execFileSync('docker', ['exec', VV + '-pg', 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', 'Implem.Pleasanter', '-At', '-c', q],
  { encoding: 'utf8', env: { ...process.env, MSYS_NO_PATHCONV: '1' } }).trim();
const column = (name, loginId) => psql(`SELECT coalesce("${name}"::text,'') FROM "Implem.Pleasanter"."Users" WHERE "LoginId"='${loginId}'`);
const checks = [];
const check = (name, ok, detail = '') => { checks.push([name, ok]); console.log(ok ? 'OK  ' : 'NG  ', name, detail); };

function totpCode(seed) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of seed) { bits += alphabet.indexOf(ch).toString(2).padStart(5, '0'); }
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const mac = crypto.createHmac('sha1', Buffer.from(bits.match(/.{8}/g).map(x => parseInt(x, 2)))).update(counter).digest();
  const o = mac[19] & 0xf;
  const n = ((mac[o] & 0x7f) << 24) | (mac[o + 1] << 16) | (mac[o + 2] << 8) | mac[o + 3];
  return String(n % 1000000).padStart(6, '0');
}

const loginIds = { totp: 'vvuser1', ldap: 'ldapuser1', saml: 'samluser1' };

// Pleasanter のログイン画面（利用者が今いる画面）でログインする。戻り値は、途中（2 段階目の前）で同意画面に着いていないか。
async function pleasanterLogin(page) {
  if (route === 'saml') {
    await page.locator('#SSOLogin').click();
    await page.locator('#username').fill('samluser1');
    await page.locator('#password').fill(secrets.KC_USER_PASSWORD);
    await page.locator('#kc-login').click();
  } else {
    await page.locator('#Users_LoginId').fill(loginIds[route]);
    await page.locator('#Users_Password').fill(route === 'ldap' ? secrets.LDAP_USER_PASSWORD : secrets.USER1_PASSWORD);
    await page.locator('#Login').click();
  }
  await page.waitForTimeout(4000);
  await page.waitForLoadState('networkidle');
  if (route === 'totp') {
    check('TOTP の入力前は、同意画面に進まない', await page.locator('button[value=approve]').count() === 0);
    const firstTime = await page.locator('#qrCodeText').count() > 0;
    console.log('INFO TOTP の画面:', firstTime ? '初回の登録' : '登録済み');
    await page.locator('#FirstTotpAuthenticationCode').click();
    await page.keyboard.type(totpCode(column('SecretKey', 'vvuser1')));
    await page.locator('#SecondaryAuthenticate').click();
    await page.waitForTimeout(4000);
    await page.waitForLoadState('networkidle');
  }
}

(async () => {
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const newContext = () => browser.newContext({ locale: 'ja-JP', ignoreHTTPSErrors: true });

  // LDAP・SAML の利用者は、本体の初回ログインで作られる。API キーは本体の画面の機能で本人が発行しておく。
  if (route !== 'totp') {
    const ctx = await newContext(); const page = await ctx.newPage();
    await page.goto(BASE + '/users/login');
    await pleasanterLogin(page);
    const made = await ctx.request.post(BASE + '/users/createapikey', { data: 'ControlId=CreateApiKey', headers: { 'content-type': 'application/x-www-form-urlencoded' } });
    check(`[前提] 本体の ${route} のログインで利用者が作られ、API キーを発行した`, made.status() === 200 && column('ApiKey', loginIds[route]).length === 128, String(made.status()));
    await ctx.close();
  }

  const key = () => column('ApiKey', loginIds[route]);
  const passes = route === 'totp' ? 2 : 1;
  for (let pass = 1; pass <= passes; pass++) {
    const ctx = await newContext(); const page = await ctx.newPage();
    const registration = await ctx.request.post(BASE + '/connect/register', { data: { client_name: VV, redirect_uris: [CALLBACK], grant_types: ['authorization_code'], response_types: ['code'], token_endpoint_auth_method: 'none' } });
    const clientId = (await registration.json()).client_id;
    const verifier = crypto.randomBytes(32).toString('base64url');
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    let callback = null;
    await ctx.route(CALLBACK + '**', r => { callback = r.request().url(); r.fulfill({ status: 200, body: 'callback' }); });
    await page.goto(BASE + '/connect/authorize?' + new URLSearchParams({ client_id: clientId, response_type: 'code', redirect_uri: CALLBACK, scope: 'mcp', state: 's415', code_challenge: challenge, code_challenge_method: 'S256', resource: BASE + '/mcp' }));
    check(`[${pass} 回目] 未ログインは本体のログイン画面へ転送`, page.url().startsWith(BASE + '/users/login'), page.url().replace(/\?.*/, ''));
    await pleasanterLogin(page);
    const consent = await page.locator('button[value=approve]').count() === 1;
    check(`[${pass} 回目] 本体の ${route} のログイン後にラッパーの同意画面へ戻る（ログイン ID を表示）`, consent && (await page.content()).includes(loginIds[route]), page.url().replace(/\?.*/, ''));
    if (!consent) { await ctx.close(); continue; }
    await page.locator('button[value=approve]').click();
    for (let i = 0; i < 40 && !callback; i++) { await page.waitForTimeout(250); }
    const code = callback && new URL(callback).searchParams.get('code');
    check(`[${pass} 回目] 同意後にコードが届く`, !!code);
    const token = await ctx.request.post(BASE + '/connect/token', { form: { grant_type: 'authorization_code', code, redirect_uri: CALLBACK, client_id: clientId, code_verifier: verifier, resource: BASE + '/mcp' } });
    const json = await token.json();
    check(`[${pass} 回目] トークンを発行し、API キーを含まない`, token.status() === 200 && !!json.access_token && !JSON.stringify(json).includes(key()), String(token.status()));
    const mcp = async (body, session) => ctx.request.post(BASE + '/mcp', { headers: { authorization: 'Bearer ' + json.access_token, accept: 'application/json, text/event-stream', ...(session ? { 'mcp-session-id': session } : {}) }, data: body });
    const init = await mcp({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: VV, version: '1' } } });
    const list = await mcp({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }, init.headers()['mcp-session-id']);
    const tools = ((await list.text()).match(/"name"\s*:/g) || []).length;
    check(`[${pass} 回目] POST /mcp の initialize と tools/list が成功`, init.status() === 200 && list.status() === 200 && tools > 0, `init ${init.status()} tools ${tools}`);
    await ctx.close();
  }
  await browser.close();
  const ng = checks.filter(([, ok]) => !ok);
  console.log(`\n結果: ${checks.length - ng.length}/${checks.length} 成功`);
  process.exit(ng.length ? 1 : 0);
})().catch(e => { console.error('例外', e.message.split('\n')[0]); process.exit(2); });
