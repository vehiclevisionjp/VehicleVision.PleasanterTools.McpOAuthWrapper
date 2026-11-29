// 項目 7: パスキー（CDP の仮想認証器）。登録 → ログアウト → パスキーでログイン → Cookie 転送
const L = require('./lib.cjs');
const brief = r => ({ http: r.http, sc: r.summary && r.summary.statusCode, total: r.summary && r.summary.totalCount, loginId: r.summary && r.summary.loginId });
(async () => {
  const b = await L.launch(); const ctx = await b.newContext(); const page = await ctx.newPage();
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
  const who = async l => L.show(l, brief(await L.probe(ctx, '?names=.AspNetCore.Cookies')));
  page.on('request', r => { if (r.method() === 'POST' && /passkey/i.test(r.url())) console.log('POST', r.url().replace(L.BASE, ''), (r.postData() || '').slice(0, 120).replace(/[A-Za-z0-9_-]{60,}/g, '<長い値>')); });
  page.on('response', async r => { if (r.request().method() === 'POST' && /passkey/i.test(r.url())) { const t = await r.text().catch(() => ''); console.log('RES', r.status(), r.url().replace(L.BASE, ''), t.slice(0, 160).replace(/[A-Za-z0-9_-]{60,}/g, '<長い値>')); } });
  await L.login(page, 'vvuser1', L.secrets.USER2_PASSWORD);
  await who('7a パスワードログイン後');
  await page.goto(L.BASE + '/users/2'); await page.waitForLoadState('networkidle');
  await page.locator('#OpenPasskeyDialog').click(); await page.waitForTimeout(1500);
  console.log('ダイアログのボタン', await page.locator('#PasskeyDialog button:visible, #PasskeyDialog input:visible').evaluateAll(e => e.map(x => (x.id || x.name) + '|' + (x.innerText || x.value || '').trim())));
  await page.screenshot({ path: 'temp-passkey-dialog.png' }).catch(() => {});
  const regBtn = page.locator('#PasskeyDialog button:visible').first();
  await regBtn.click(); await page.waitForTimeout(3000);
  console.log('登録後の仮想認証器の資格情報数', (await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials.length);
  console.log('ダイアログの文言', (await page.locator('#PasskeyDialog').innerText()).replace(/\s+/g, ' ').slice(0, 300));
  await page.goto(L.BASE + '/users/logout'); await page.waitForLoadState('networkidle');
  await who('7b ログアウト後');
  await page.goto(L.BASE + '/users/login'); await page.waitForLoadState('networkidle');
  await page.locator('#PasskeyLogin').click(); await page.waitForTimeout(4000);
  console.log('パスキーのログイン後 URL', page.url().replace(L.BASE, ''), 'Cookie名', (await ctx.cookies()).map(c => c.name));
  await who('7c パスキーでログイン後');
  await b.close();
})();
