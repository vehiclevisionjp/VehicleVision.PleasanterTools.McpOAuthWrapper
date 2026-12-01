// #227 の確認: LoginModes に ApiKey と PleasanterSession の両方を設定した画面が、新しい静的ファイルの接頭辞で崩れないこと、
// API キーでのログインから同意画面まで進めることを確認する。使い方: PLAYWRIGHT_CORE=... node both.cjs <workdir>
const fs = require('fs'); const path = require('path'); const { execFileSync } = require('child_process'); const crypto = require('crypto');
const workdir = path.resolve(process.argv[2]);
const { chromium } = require(process.env.PLAYWRIGHT_CORE);
const BASE = 'http://localhost:18212'; const CB = 'http://localhost:18299/callback';
const key = execFileSync('docker', ['exec', 'vv212-pg', 'psql', '-U', 'postgres', '-d', 'Implem.Pleasanter', '-At', '-c', `SELECT "ApiKey" FROM "Implem.Pleasanter"."Users" WHERE "LoginId"='vvuser1'`], { encoding: 'utf8', env: { ...process.env, MSYS_NO_PATHCONV: '1' } }).trim();
(async () => {
  const reg = await (await fetch(BASE + '/connect/register', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ client_name: 'vv212b', redirect_uris: [CB], grant_types: ['authorization_code'], response_types: ['code'], token_endpoint_auth_method: 'none' }) })).json();
  const ch = crypto.createHash('sha256').update('v'.repeat(43)).digest('base64url');
  const url = BASE + '/connect/authorize?' + new URLSearchParams({ client_id: reg.client_id, response_type: 'code', redirect_uri: CB, scope: 'mcp', state: 's', code_challenge: ch, code_challenge_method: 'S256', resource: BASE + '/mcp' });
  const b = await chromium.launch({ channel: 'msedge' }); const page = await (await b.newContext()).newPage();
  const statuses = []; page.on('response', r => { if (/\/(account\/assets|assets)\//.test(r.url())) { statuses.push(r.status() + ' ' + new URL(r.url()).pathname); } });
  await page.goto(url); await page.waitForLoadState('networkidle');
  const font = await page.evaluate(() => getComputedStyle(document.body).fontFamily);
  const ok = (n, v, d = '') => console.log(v ? 'OK  ' : 'NG  ', n, d);
  ok('静的ファイルがすべて 200（/account/assets/）', statuses.length >= 4 && statuses.every(s => s.startsWith('200 /account/assets/')), statuses.join(', '));
  ok('スタイルが適用されている（Zen 系のフォント指定）', /Zen/.test(font), font.slice(0, 60));
  ok('API キーの入力と「Pleasanter でログイン」が並ぶ', await page.locator('input[name=apiKey]').count() === 1 && await page.locator('form[method=get] button').count() === 1);
  await page.locator('input[name=apiKey]').fill(key); await page.locator('button[value=login]').click(); await page.waitForLoadState('networkidle');
  ok('API キーのログインから同意画面へ進める', await page.locator('button[value=approve]').count() === 1);
  await b.close();
})();
