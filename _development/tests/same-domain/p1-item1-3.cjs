// 項目 1（ログイン・別人・ログアウト）と 項目 3（Cookie の属性）
const L = require('./lib.cjs');
const brief = r => ({ http: r.http, sc: r.summary && r.summary.statusCode, total: r.summary && r.summary.totalCount, userId: r.summary && r.summary.userId, loginId: r.summary && r.summary.loginId, sent: r.sentCookieNames });
(async () => {
  const b = await L.launch();
  const ctx = await b.newContext();
  const page = await ctx.newPage();
  const sets = [];
  page.on('response', r => { const sc = r.headers()['set-cookie']; if (sc) sets.push([r.status(), r.request().method(), r.url().replace(L.BASE, ''), sc.split('\n').map(s => s.replace(/=[^;]*/, m => '=<' + (m.length - 1) + 'ch>'))]); });
  L.show('1a 未ログイン', brief(await L.probe(ctx, '?names=*')));
  await L.login(page, 'vvuser1', L.secrets.USER2_PASSWORD);
  console.log('login result url', page.url().replace(L.BASE, ''));
  if (await page.locator('#Users_ChangedPassword').isVisible().catch(() => false)) { console.log('(パスワード変更を要求された)'); }
  const cookiesPre = await ctx.cookies();
  L.show('3 cookies', cookiesPre.map(c => ({ n: c.name, path: c.path, domain: c.domain, sameSite: c.sameSite, secure: c.secure, httpOnly: c.httpOnly, session: c.expires === -1, valueLen: c.value.length })));
  L.show('1b ログイン後 全Cookie', brief(await L.probe(ctx, '?names=*')));
  L.show('1c .AspNetCore.Cookies のみ', brief(await L.probe(ctx, '?names=.AspNetCore.Cookies')));
  L.show('1d Pleasanter_SessionGuid のみ', brief(await L.probe(ctx, '?names=Pleasanter_SessionGuid')));
  L.show('1e Cookie 無し(names=none)', brief(await L.probe(ctx, '?names=none')));
  // ログアウト前の Cookie 値を退避
  const saved = cookiesPre.map(c => ({ ...c }));
  await page.goto(L.BASE + '/users/logout');
  await page.waitForLoadState('networkidle');
  console.log('after logout url', page.url().replace(L.BASE, ''));
  L.show('1f ログアウト後 (ブラウザーの現 Cookie)', brief(await L.probe(ctx, '?names=*')));
  L.show('cookies after logout', (await ctx.cookies()).map(c => ({ n: c.name, valueLen: c.value.length })));
  // 旧 Cookie の再利用（リプレイ）
  const ctx2 = await b.newContext();
  await ctx2.addCookies(saved.map(c => ({ name: c.name, value: c.value, domain: c.domain, path: c.path })));
  L.show('1g ログアウト前の Cookie を再利用', brief(await L.probe(ctx2, '?names=*')));
  // 別人へ切り替え
  await L.login(page, 'Administrator', L.secrets.ADMIN_PASSWORD);
  L.show('1h 別人(Administrator)でログイン', brief(await L.probe(ctx, '?names=*')));
  // ログイン済みで /users/login を開くとどうなるか
  await page.goto(L.BASE + "/users/login"); await page.waitForLoadState("networkidle");
  console.log("1i ログイン済みで /users/login を開いた時の URL:", page.url().replace(L.BASE, ""), "ログイン欄の有無:", await page.locator("#Users_LoginId").count());
  L.show("1i 別人へ切替前の本人", brief(await L.probe(ctx, "?names=*")));
  await page.goto(L.BASE + "/users/logout"); await page.waitForLoadState("networkidle");
  await L.login(page, "vvuser1", L.secrets.USER2_PASSWORD);
  L.show("1j ログアウト→別人(vvuser1)でログイン", brief(await L.probe(ctx, "?names=*")));
  console.log("Set-Cookie 履歴"); sets.forEach(s => console.log(JSON.stringify(s)));
  await b.close();
})();
