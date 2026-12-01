// 項目 9: LDAP（OpenLDAP）。LDAP のパスワードでログイン → Cookie 転送
const L = require('./lib.cjs');
const brief = r => ({ http: r.http, sc: r.summary && r.summary.statusCode, total: r.summary && r.summary.totalCount, loginId: r.summary && r.summary.loginId });
(async () => {
  const b = await L.launch(); const ctx = await b.newContext(); const page = await ctx.newPage();
  const who = async l => L.show(l, brief(await L.probe(ctx, '?names=.AspNetCore.Cookies')));
  await who('9a 未ログイン');
  await page.goto(L.BASE + '/users/login');
  await page.locator('#Users_LoginId').fill('ldapuser1'); await page.locator('#Users_Password').fill(L.secrets.LDAP_USER_PASSWORD + 'x');
  await page.locator('#Login').click(); await page.waitForTimeout(3500);
  await who('9b LDAP の誤パスワード後');
  await page.goto(L.BASE + '/users/login');
  await page.locator('#Users_LoginId').fill('ldapuser1'); await page.locator('#Users_Password').fill(L.secrets.LDAP_USER_PASSWORD);
  await page.locator('#Login').click(); await page.waitForTimeout(4000);
  console.log('LDAP ログイン後 URL', page.url().replace(L.BASE, ''), 'Cookie名', (await ctx.cookies()).map(c => c.name));
  await who('9c LDAP の正パスワードでログイン後');
  console.log('Users の行', L.sql(`select "UserId","LoginId","Name","Password" is null or "Password"='' as pwempty,"LdapSearchRoot" from "Implem.Pleasanter"."Users" where "LoginId"='ldapuser1'`));
  await b.close();
})();
