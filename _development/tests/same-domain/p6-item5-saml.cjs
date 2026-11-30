// SAML ログイン（Keycloak）。ReturnUrl が保たれるか、HTTP で失敗する原因（Cookie の属性）の切り分け。
// 使い方: BASE=<公開オリジン> node p6-item5-saml.cjs <workdir> <ラベル> [ReturnUrl]
const L = require('./lib.cjs');
const RET = process.argv[4] || '/wrapper/connect/authorize?client_id=x&state=abc';
const brief = r => ({ http: r.http, sc: r.summary && r.summary.statusCode, loginId: r.summary && r.summary.loginId });
(async () => {
  const label = process.argv[3] || '';
  const b = await L.launch(); const ctx = await b.newContext(); const page = await ctx.newPage();
  const sets = [];
  page.on('response', async r => { for (const h of await r.headersArray().catch(() => [])) { if (h.name.toLowerCase() === 'set-cookie') { sets.push(r.status() + ' ' + r.url().replace(L.BASE, '').replace(/\?.*/, '?…') + '  ' + h.value.replace(/=[^;]*/, '=<値>')); } } });
  await page.goto(L.BASE + '/users/login?ReturnUrl=' + encodeURIComponent(RET)); await page.waitForLoadState('networkidle');
  console.log(label, 'SSO ボタン', await page.locator('#SSOLogin').evaluate(e => ({ tag: e.tagName, href: e.getAttribute('href'), onclick: e.getAttribute('onclick') })).catch(() => '(なし)'));
  await page.locator('#SSOLogin').click(); await page.waitForTimeout(3500);
  console.log(label, 'SSO クリック後 URL', page.url().replace(/\?.*/, '?…'));
  console.log(label, 'ここまでの Set-Cookie', sets.splice(0));
  console.log(label, 'ブラウザーの Cookie', (await ctx.cookies()).map(c => ({ n: c.name.slice(0, 12), d: c.domain, secure: c.secure, ss: c.sameSite })));
  await page.locator('#username').fill('samluser1'); await page.locator('#password').fill(L.secrets.KC_USER_PASSWORD);
  await page.locator('#kc-login').click(); await page.waitForTimeout(5000);
  console.log(label, 'IdP 認証後 URL', page.url().replace(L.BASE, ''));
  console.log(label, 'IdP 後の Set-Cookie', sets.splice(0));
  console.log(label, '画面', (await page.locator('body').innerText().catch(() => '')).slice(0, 160).replace(/\s+/g, ' '));
  L.show(label + ' 本人確認', brief(await L.probe(ctx, '?names=.AspNetCore.Cookies')));
  await b.close();
})();
