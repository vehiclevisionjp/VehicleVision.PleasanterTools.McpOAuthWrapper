// 項目 10: SAML（Keycloak）。SSO ログイン → Cookie 転送
const L = require('./lib.cjs');
const brief = r => ({ http: r.http, sc: r.summary && r.summary.statusCode, total: r.summary && r.summary.totalCount, loginId: r.summary && r.summary.loginId });
(async () => {
  const b = await L.launch(); const ctx = await b.newContext(); const page = await ctx.newPage();
  const who = async l => L.show(l, brief(await L.probe(ctx, '?names=.AspNetCore.Cookies')));
  await who('10a 未ログイン');
  await page.goto(L.BASE + '/users/login'); await page.waitForLoadState('networkidle');
  await page.locator('#SSOLogin').click(); await page.waitForTimeout(3000);
  console.log('SSO クリック後 URL', page.url().replace(/\?.*/, '?…'));
  await who('10b IdP のログイン画面の時点');
  await page.locator('#username').fill('samluser1'); await page.locator('#password').fill(L.secrets.KC_USER_PASSWORD);
  await page.locator('#kc-login').click(); await page.waitForTimeout(5000);
  console.log('IdP 認証後 URL', page.url().replace(L.BASE, ''), 'Cookie名', (await ctx.cookies()).map(c => c.name));
  console.log((await page.locator('body').innerText().catch(() => '')).slice(0, 200).replace(/\s+/g, ' '));
  await who('10c SAML ログイン後');
  console.log('Users の行', L.sql(`select "UserId","LoginId","Name" from "Implem.Pleasanter"."Users" where "LoginId" like 'saml%'`));
  await b.close();
})();
