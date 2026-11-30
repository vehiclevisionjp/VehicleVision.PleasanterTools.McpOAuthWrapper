// 初回: Administrator の初期パスワードを変更し、API キーの作成ボタンの送信内容を観測する
const L = require('./lib.cjs');
(async () => {
  const b = await L.launch();
  const ctx = await b.newContext();
  const page = await ctx.newPage();
  await L.login(page, 'Administrator', 'pleasanter');
  await page.locator('#Users_ChangedPassword').fill(L.secrets.ADMIN_PASSWORD);
  await page.locator('#Users_ChangedPasswordValidator').fill(L.secrets.ADMIN_PASSWORD);
  await page.locator('[data-action="ChangePasswordAtLogin"]').click();
  await page.waitForLoadState('networkidle');
  console.log('after change url', page.url().replace(L.BASE, ''));
  await L.login(page, 'Administrator', L.secrets.ADMIN_PASSWORD);
  console.log('after login url', page.url().replace(L.BASE, ''));
  console.log((await ctx.cookies()).map(c => ({ n: c.name, p: c.path, d: c.domain, s: c.sameSite, sec: c.secure, ho: c.httpOnly, exp: c.expires, len: c.value.length })));
  L.show('whoami(all)', await L.probe(ctx, '?names=*'));
  await b.close();
})();
